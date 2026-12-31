-- net/stack.lua
-- Universal network stack. The same code runs a host or a router:
--   forwarding = false  => host (drops packets not addressed to it)
--   forwarding = true   => router (routes packets between interfaces)
-- Wireless is just another interface type (see net/iface.lua).
--
-- Ports: every UDP/TCP packet carries a source port (sport) and a destination
-- port (dport). A service binds its well-known port; a client opens a socket on
-- a free ephemeral port, sends from it, and the server replies to that port:
--
--   local sock = stack:udp()                         -- ephemeral port, e.g. 51234
--   sock.handler = function(pck, t) ... end          -- answers arrive here
--   sock:send("10.1.1.9", 53, { ... })               -- sport 51234 => dport 53
--
--   local svc = stack:udp(53, function(pck, t) svc:reply(pck, { ... }) end)
--
-- Sending: while stack:run() is active every interface has its own sender coroutine and
-- stack:output only puts the packet in that interface's queue and returns at once. That
-- matters because cee.send blocks its caller for a server tick and CC throws away every
-- event that arrives for a coroutine while it waits: sending from the receive loop made
-- the stack deaf (packets AND timers) whenever it was busy sending. Before run() (e.g.
-- the DHCP exchange in host.new) packets are sent directly. A true from send/output
-- therefore means "accepted"; later failures show up in stats and stack.onSendFailure.
--
-- Observability: the stack counts what it receives, drops and sends, per interface
-- (stack:stats(), stack:statsLines(), or opts.statsInterval for a periodic log line).
-- Send failures are reported by stack:output / stack:send / stack:ping (false + reason)
-- and by the stack.onSendFailure(ifaceName, packet, reason) hook. Note that cee.send
-- itself reports nothing, so a hub that silently drops a packet under load can only be
-- seen indirectly: tx_peak_pps (packets in the busiest second) and tx_bytes (opt-in with
-- opts.statsBytes) show how bursty the traffic was.

local ipmod = require("net.ip")
local routeMod = require("net.route")
local neighMod = require("net.neigh")
local ifaceMod = require("net.iface")
local ICMP = ipmod.ICMP
local unpack = table.unpack or unpack

-- FIFOs for the transmit queues
---@return Fifo
local function newFifo() return { items = {}, first = 1, last = 0, n = 0 } end

---@param fifo Fifo
---@param item ippacket
local function push(fifo, item)
    fifo.last = fifo.last + 1
    fifo.items[fifo.last] = item
    fifo.n = fifo.n + 1
end

---@param fifo Fifo
---@return ippacket?
local function pop(fifo)
    local item = fifo.items[fifo.first]
    fifo.items[fifo.first] = nil
    fifo.first = fifo.first + 1
    fifo.n = fifo.n - 1
    return item
end

-- Small control traffic (ICMP, TCP ACKs, DNS, DHCP) is sent ahead of bulk data waiting
-- for the same interface, so a ping doesn't queue behind a burst of audio.
--- @param packet ippacket
--- @return boolean
local function isControl(packet)
    local t = packet.data
    if type(t) ~= "table" then return false end
    if t.protocol == "ICMP" then return true end
    if t.protocol == "TCP" then return t.packet_type == "ACK" end
    if t.protocol == "UDP" then
        local s, d = t.sport, t.dport
        return s == 53 or d == 53 or s == 67 or d == 67 or s == 68 or d == 68
    end
    return false
end

---@generic T
---@param value T
---@param depth integer
---@return T
local function copyValue(value, depth)
    if type(value) ~= "table" or depth > 16 then return value end

    ---@cast value table<any, any>
    ---@type table<any, any>
    local copy = {}
    for k, v in pairs(value) do
        copy[k] = copyValue(v, depth + 1)
    end
---@diagnostic disable-next-line: undefined-doc-name
    ---@cast copy T
    return copy
end
---@alias IngressMode "strict"|"loose"|"off"

---@class IngressConfig
---@field default? IngressMode
---@field interfaces? table<string, IngressMode>

---@class StackOptions
---@field ip? ipaddress
---@field mac? macaddress Must match .host identity
---@field hostname? string
---@field forwarding? boolean true = act as a router
---@field ingress? IngressConfig
---@field strictIngress? boolean legacy shortcut for ingress.default
---@field ttl? integer Default packet TTL (64)
---@field routes? RouteTable
---@field arpTimeout? integer Milliseconds before a neighbor entry expires
---@field maxNeighbors? integer
---@field neighborPolicy? NeighborPolicy
---@field sweepInterval? number Seconds between neighbor-table sweeps
---@field log? (fun(msg: string): nil | false) false = silent
---@field logEvents? boolean Log raw events received by the stack loop
---@field statsInterval? number Seconds between periodic stats lines (0 = off)
---@field statsLog? fun(line: string)
---@field statsBytes? boolean Count tx_bytes (needs textutils)
---@field txQueue? integer Packets queued per interface and priority
---@field hardwareStats? fun(): table<string, integer>
---@field firewall? FirewallConfig
---@field dhcp? DhcpServerConfig
---@field dns? ipaddress
---@field nat? NatConfig
---@field addresses? table<string, ipaddress> Per-interface addresses
---@field shared? boolean

---@class Fifo
---@field items table<integer, ippacket>
---@field first integer
---@field last integer
---@field n integer

---@class StackCounters
---@field rx_events? integer
---@field rx_own? integer
---@field rx_filtered? integer
---@field rx_invalid? integer
---@field rx_spoofed? integer
---@field rx_unconfigured? integer
---@field rx_neighbor_full? integer
---@field rx_not_for_us? integer
---@field rx_unclaimed? integer
---@field delivered? integer
---@field forwarded? integer
---@field closed_port? integer
---@field hairpin_dropped? integer
---@field firewall_denied? integer
---@field ttl_expired? integer
---@field no_route? integer
---@field nat_out? integer
---@field nat_in? integer
---@field nat_no_port? integer
---@field nat_no_flow? integer
---@field tx_packets? integer
---@field tx_failed? integer
---@field tx_bytes? integer
---@field tx_peak_pps? integer
---@field tx_queue_peak? integer
---@field tx_queue_full? integer

---@class StackStats
---@field interfaces table<string, StackCounters>
---@field total StackCounters
---@field seconds number
---@field hardware? table<string, integer>

---@class Stack
---@field ip ipaddress Primary alias (first address assigned)
---@field mac macaddress
---@field hostname string
---@field dnsServer? ipaddress
---@field dnsCache? table<string, DnsCacheEntry>
---@field hosts table<string, ipaddress>
---@field forwarding boolean
---@field ingressDefault IngressMode
---@field ingressInterfaces table<string, IngressMode>
---@field strictIngress boolean Legacy; true when ingressDefault == "strict"
---@field defaultTTL integer
---@field sweepInterval number
---@field interfaces table<string, netinterface>
---@field ifaceList netinterface[]
---@field routes RouteTable
---@field neighbors NeighborTable
---@field firewall? Firewall
---@field dhcpServer? DhcpServer
---@field dhcpClient? DhcpClient Primary (compat)
---@field dhcpClients? table<string, DhcpClient>
---@field dhcpLease? DhcpLease
---@field nat? Nat
---@field addresses table<string, ipaddress>
---@field ownedIps table<ipaddress, string> Reverse of addresses
---@field udpHandlers table<port, function>
---@field tcpHandlers table<port, function>
---@field workers table<integer, fun()>
---@field icmpHandler? function
---@field onEvent? fun(ev: table)
---@field onSendFailure? fun(ifaceName: string, packet: ippacket, reason: string)
---@field counters table<string, StackCounters>
---@field txWindow table<string, {second: integer, count: integer}>
---@field reportPeak table<string, integer>
---@field txq table<string, {control: Fifo, bulk: Fifo, streak: integer}>
---@field txActive table<string, boolean>
---@field txIdle table<string, boolean>
---@field loopbackQueue Fifo
---@field loopbackActive boolean
---@field loopbackIdle boolean
---@field txQueueMax integer
---@field hardwareStats? fun(): table<string, integer>
---@field statsBytes boolean
---@field statsInterval? number
---@field statsLog fun(line: string)
---@field statsSince number
---@field nextStatsAt number
---@field lastReport StackStats
---@field shared? boolean
---@field log (fun(msg: string): nil | false)
---@field logEvents boolean
local Stack = {}
Stack.__index = Stack

local HOST_FILE = ".host"
local ingressModes = { strict = true, loose = true, off = true }
---@return macaddress
local function persistentMAC()
    local computerId = os.getComputerID()
    assert(type(computerId) == "number" and computerId % 1 == 0
        and computerId >= 0 and computerId <= 4294967295,
        "Cannot create network identity: invalid computer ID")

    local expected = string.format("02:CC:%02X:%02X:%02X:%02X",
        math.floor(computerId / 16777216) % 256,
        math.floor(computerId / 65536) % 256,
        math.floor(computerId / 256) % 256,
        computerId % 256)

    if fs.exists(HOST_FILE) then
        local file, err = fs.open(HOST_FILE, "r")
        if not file then error("Cannot read " .. HOST_FILE .. ": " .. tostring(err), 0) end
        local stored = file.readAll():match("^%s*(.-)%s*$")
        file.close()
        if not ipmod.validMAC(stored) then
            error(HOST_FILE .. " contains an invalid MAC address", 0)
        end
        if stored:upper() ~= expected then
            error(HOST_FILE .. " does not match this computer ID; refusing to start", 0)
        end
        return expected
    end

    local file, err = fs.open(HOST_FILE, "w")
    if not file then error("Cannot create " .. HOST_FILE .. ": " .. tostring(err), 0) end
    local wrote, writeError = pcall(file.write, expected .. "\n")
    local closed, closeError = pcall(file.close)
    if not wrote then
        error("Cannot write " .. HOST_FILE .. ": " .. tostring(writeError), 0)
    end
    if not closed then
        error("Cannot close " .. HOST_FILE .. ": " .. tostring(closeError), 0)
    end

    return expected
end


---@param opts StackOptions
---@return IngressMode
---@return table<string, IngressMode>
local function parseIngressConfig(opts)
    if opts.ingress == nil then
        return opts.strictIngress == false and "off" or "strict", {}
    end

    assert(type(opts.ingress) == "table", "ingress must be a configuration table")
    ---@type IngressMode
    local default = opts.ingress.default or "strict"
    assert(ingressModes[default], "ingress.default must be strict, loose, or off")
    ---@type table<string, IngressMode>
    local interfaces = opts.ingress.interfaces or {}
    assert(type(interfaces) == "table", "ingress.interfaces must be a table")
    for name, mode in pairs(interfaces) do
        assert(type(name) == "string" and ingressModes[mode],
            "ingress interface modes must map interface names to strict, loose, or off")
    end
    return default, interfaces
end

local LOOPBACK_NETWORK = assert(ipmod.parse("127.0.0.0"))

---@param address ipaddress
---@return boolean
local function isLoopbackAddress(address)
    local parsed = ipmod.parse(address)
    return parsed ~= nil and ipmod.inSubnet(parsed, LOOPBACK_NETWORK, 8)
end

---@param routeTable RouteTable
local function getDefaultRoutes(routeTable)
    routeTable:add("127.0.0.0/8", "loopback", 0)
    return routeTable
end

-- Construction
--- opts: ip, mac, hostname, forwarding, strictIngress, ttl, routes,
---       arpTimeout, maxNeighbors, neighborPolicy, sweepInterval, log,
---       statsInterval (seconds between stats log lines, 0/nil = off),
---       statsLog (function(line), default print), statsBytes (count tx_bytes),
---       txQueue (max packets queued per interface and priority, default 64), hardwareStats,
---       logEvents (print every raw OS event received by the stack loop)
---@param opts? StackOptions
---@return Stack
function Stack.new(opts)
    opts = opts or {}
---@diagnostic disable-next-line: param-type-mismatch
    local self = setmetatable({}, Stack)
    self.ip = opts.ip or "0.0.0.0"
    self.addresses = {}   -- ifaceName => "ip"
    self.ownedIps  = {}   -- "ip" => ifaceName
    self.mac = persistentMAC()
    if opts.mac ~= nil then
        assert(ipmod.validMAC(opts.mac) and opts.mac:upper() == self.mac,
            "Custom MAC addresses are not allowed; identity is stored in " .. HOST_FILE)
    end
    self.hostname = opts.hostname or "Host"
    -- Names (see net/dns.lua): a static DNS server for hosts without DHCP, and a
    -- local override table that never touches the network.
    if opts.dns ~= nil then
        assert(ipmod.parse(opts.dns), "dns must be a server address")
    end
    self.dnsServer = opts.dns
    self.hosts = {}
    self.forwarding = opts.forwarding or false
    self.ingressDefault, self.ingressInterfaces = parseIngressConfig(opts)
    self.strictIngress = self.ingressDefault == "strict"
    self.defaultTTL = opts.ttl or 64
    self.sweepInterval = opts.sweepInterval or 5 -- seconds
    self.interfaces = {}
    self.ifaceList = {}
    self.routes = getDefaultRoutes(opts.routes or routeMod.new())
    self.neighbors = neighMod.new(opts.arpTimeout or 60000, opts.maxNeighbors or 32,
        opts.neighborPolicy)
    if opts.firewall then
        assert(type(opts.firewall) == "table", "firewall must be a configuration table")
        if opts.firewall.enabled then
            self.firewall = require("net.firewall").new(self.routes, opts.firewall)
        end
    end
    if opts.nat then
        assert(type(opts.nat) == "table", "nat must be a configuration table")
        if opts.nat.enabled then
            self.nat = require("net.nat").new(self, opts.nat)
        end
    end
    if opts.addresses then
        for ifaceName, address in pairs(opts.addresses) do
            self:setAddress(ifaceName, address)
        end
    end
    if opts.dhcp then
        assert(type(opts.dhcp) == "table", "dhcp must be a configuration table")
        if opts.dhcp.enabled then
            self.dhcpServer = require("net.dhcp").newServer(self, opts.dhcp)
        end
    end
    self.udpHandlers = {}
    self.tcpHandlers = {}
    self.workers = {}
    self.icmpHandler = nil
    self.onEvent = nil -- called for events no interface claimed
    self.onSendFailure = nil -- function(ifaceName, packet, reason), see Stack:output
    self.counters = {}   -- ifaceName => { counter = n }   (see Stack:stats)
    self.txWindow = {}   -- ifaceName => { second, count }  (for tx_peak_pps)
    self.reportPeak = {} -- ifaceName => busiest second since the last stats line
    -- transmit queues (see Stack:output) created per interface when run() starts
    self.txq, self.txActive, self.txIdle = {}, {}, {}
    self.txQueueMax = opts.txQueue or 64 -- packets waiting per interface and priority
    assert(type(self.txQueueMax) == "number" and self.txQueueMax >= 1 and self.txQueueMax % 1 == 0,
        "txQueue must be a positive integer")
    self.loopbackQueue = newFifo()
    self.loopbackActive = false
    self.loopbackIdle = false
    self.hardwareStats = opts.hardwareStats -- optional function() => { dropped = n, queued = n }
    self.statsBytes = opts.statsBytes == true
    self.statsInterval = opts.statsInterval
    self.statsLog = opts.statsLog or print
    self.statsSince = ipmod.epochSeconds()
    self.nextStatsAt = self.statsSince + (opts.statsInterval or 0)
    self.lastReport = { interfaces = {}, total = {}, seconds = 0 }
    if opts.log == nil then self.log = print else self.log = opts.log end
    assert(opts.logEvents == nil or type(opts.logEvents) == "boolean",
        "logEvents must be true or false")
    self.logEvents = opts.logEvents == true
    self:addInterface(ifaceMod.loopback("loopback", function(packet)
        return self:_queueLoopback(packet)
    end))
    return self
end

--- Assign an address to an interface. The first address assigned while stack.ip
--- is still 0.0.0.0 is promoted to the primary alias.
---@param ifaceName string
---@param address ipaddress
function Stack:setAddress(ifaceName, address)
    assert(type(ifaceName) == "string", "ifaceName must be a string")
    assert(ipmod.parse(address), "invalid address: " .. tostring(address))
    if ifaceName == "loopback" then
        assert(isLoopbackAddress(address), "loopback address must be in 127.0.0.0/8")
    end
    local old = self.addresses[ifaceName]
    if old then self.ownedIps[old] = nil end
    self.addresses[ifaceName] = address
    self.ownedIps[address] = ifaceName
    if self.ip == "0.0.0.0" and ifaceName ~= "loopback" then self.ip = address end
end

---@param ifaceName string
function Stack:clearAddress(ifaceName)
    local old = self.addresses[ifaceName]
    if old then
        self.ownedIps[old] = nil
        self.addresses[ifaceName] = nil
    end
end

---@param ifaceName string
---@return ipaddress?
function Stack:getAddress(ifaceName) return self.addresses[ifaceName] end

--- True if address is this machine's (the primary alias or any interface address).
---@param address ipaddress
---@return boolean
function Stack:ownsAddress(address)
    return address == self.ip or self.ownedIps[address] ~= nil or isLoopbackAddress(address)
end

function Stack:_log(msg)
    if self.log then self.log(msg) end
end

-- Counters
-- Per interface (the key "-" is for events that belong to no interface):
--   rx_events rx_own rx_filtered rx_invalid rx_spoofed rx_unconfigured rx_neighbor_full
--   rx_not_for_us rx_unclaimed delivered forwarded closed_port
--   hairpin_dropped firewall_denied ttl_expired no_route
--   tx_packets tx_failed tx_bytes (opt-in) tx_peak_pps (packets in the busiest second)

---@param ifaceName string
---@param key string
---@param n integer?
function Stack:_count(ifaceName, key, n)
    local c = self.counters[ifaceName]
    if not c then c = {}; self.counters[ifaceName] = c end
---@diagnostic disable-next-line: no-unknown
    c[key] = (c[key] or 0) + (n or 1)
end

--- Snapshot: { interfaces = { name = { counter = n } }, total = { counter = n }, seconds = since reset }
---@return StackStats
function Stack:stats()
    --- @type StackStats
    local snapshot = { interfaces = {}, total = {}, seconds = ipmod.epochSeconds() - self.statsSince }
    for name, counters in pairs(self.counters) do
        ---@type StackCounters
        local copy = {}
---@diagnostic disable-next-line: no-unknown
        for key, value in pairs(counters) do
---@diagnostic disable-next-line: no-unknown
            copy[key] = value
            if key == "tx_peak_pps" or key == "tx_queue_peak" then
---@diagnostic disable-next-line: no-unknown
                snapshot.total[key] = math.max(snapshot.total[key] or 0, value)
            else
---@diagnostic disable-next-line: no-unknown
                snapshot.total[key] = (snapshot.total[key] or 0) + value
            end
        end
        snapshot.interfaces[name] = copy
    end
    snapshot.hardware = self:_hardwareStats()
    return snapshot
end

--- The mod's own counters (packets it dropped / still has queued), if it exposes them.
--- Default: cee.dropped() and cee.queued() when they exist; pass opts.hardwareStats to adapt.
---@return table<string, integer>?
function Stack:_hardwareStats()
    if self.hardwareStats then
        local ok, result = pcall(self.hardwareStats)
        return ok and type(result) == "table" and result or nil
    end
    if type(cee) ~= "table" then return nil end
---@diagnostic disable-next-line: no-unknown
    local result
    for _, name in ipairs({ "dropped", "queued" }) do
        if type(cee[name]) == "function" then
            local ok, value = pcall(cee[name])
---@diagnostic disable-next-line: no-unknown
            if ok then result = result or {}; result[name] = value end
        end
    end
    return result
end

function Stack:resetStats()
    self.counters, self.txWindow, self.reportPeak = {}, {}, {}
    self.statsSince = ipmod.epochSeconds()
    self.lastReport = { interfaces = {}, total = {}, seconds = 0 }
end

local REPORT_ORDER = {
    "rx_events", "rx_own", "rx_filtered", "rx_unclaimed", "rx_invalid", "rx_spoofed",
    "rx_unconfigured", "rx_neighbor_full", "rx_not_for_us", "delivered", "forwarded",
    "closed_port", "hairpin_dropped", "firewall_denied", "ttl_expired", "no_route",
    "nat_out", "nat_in", "nat_no_port", "nat_no_flow",
    "tx_packets", "tx_failed", "tx_queue_full", "tx_bytes",
}

--- One line per interface with the non-zero counters, e.g.
---   "[stats] radio rx_events=120 forwarded=80 hairpin_dropped=40 tx_packets=80 tx_peak_pps=14"
--- With previous (an earlier snapshot) the counters are the CHANGE since then, and
--- tx_peak_pps is the busiest second since the last line instead of the lifetime peak.
---@param previous? StackStats
---@param snapshot? StackStats
---@return string[]
function Stack:statsLines(previous, snapshot)
    snapshot = snapshot or self:stats()
    --- @type string[]
    local names = {}
    for name in pairs(snapshot.interfaces) do names[#names + 1] = name end
    table.sort(names)
    ---@type string[]
    local lines = {}
    for _, name in ipairs(names) do
        local current = snapshot.interfaces[name]
        local before = previous and previous.interfaces[name] or {}
        ---@type string[]
        local parts = {}
        for _, key in ipairs(REPORT_ORDER) do
            local value = (current[key] or 0) - (before[key] or 0)
            if value ~= 0 then parts[#parts + 1] = key .. "=" .. value end
        end
        local peak = previous and (self.reportPeak[name] or 0) or current.tx_peak_pps
        if peak and peak > 0 and #parts > 0 then parts[#parts + 1] = "tx_peak_pps=" .. peak end
        if #parts > 0 and (current.tx_queue_peak or 0) > 1 then
            parts[#parts + 1] = "tx_queue_peak=" .. current.tx_queue_peak
        end
        if #parts > 0 then lines[#lines + 1] = "[stats] " .. name .. " " .. table.concat(parts, " ") end
    end
    return lines
end

---@param i netinterface
---@return boolean
function Stack:addInterface(i)
    if not i then return false end -- e.g. radioFromPeripherals found no radio
    assert(i.name ~= "loopback" or not self.interfaces.loopback,
        "The loopback interface is built in and cannot be replaced")
    self.interfaces[i.name] = i
    self.ifaceList[#self.ifaceList + 1] = i
    return true
end

local function checkPort(port)
    assert(type(port) == "number" and port % 1 == 0 and port >= 0 and port <= 65535,
        "port must be an integer from 0 to 65535")
end

--- Bind a local port. handler(packet, transport, stack, iface) gets every packet
--- addressed to it. Binding a port that is already taken is an error (it used to
--- silently replace the old handler); pass replace = true to take it over.
---@param port port
---@param handler function
---@param replace? boolean
function Stack:bindUDP(port, handler, replace)
    checkPort(port)
    if self.udpHandlers[port] and not replace then
        error("UDP port " .. port .. " is already bound", 2)
    end
    self.udpHandlers[port] = handler
end

---@param port port
---@param handler fun(pck: ippacket, t: tcptransport, s: Stack)
---@param replace? boolean
function Stack:bindTCP(port, handler, replace)
    checkPort(port)
    if self.tcpHandlers[port] and not replace then
        error("TCP port " .. port .. " is already bound", 2)
    end
    self.tcpHandlers[port] = handler
end

---@param port port
function Stack:unbindUDP(port) self.udpHandlers[port] = nil end
---@param port port
function Stack:unbindTCP(port) self.tcpHandlers[port] = nil end
---@param handler fun(pck: ippacket, t: icmptransport)
function Stack:onICMP(handler) self.icmpHandler = handler end

--- Name => address (see net/dns.lua). Blocks, so call it from your own coroutine
--- (inside host.run), not from a handler. Returns the address or nil + reason.
---@param name string
---@param opts? {timeout?: number, server?: ipaddress}
---@return ipaddress?, string?
function Stack:resolve(name, opts)
    return require("net.dns").resolve(self, name, opts)
end

--- A free ephemeral port (not used by UDP or TCP). Bind it right away.
---@return port
function Stack:allocPort()
    for _ = 1, 200 do
        local port = math.random(ipmod.EPHEMERAL_FIRST, ipmod.EPHEMERAL_LAST)
        if not self.udpHandlers[port] and not self.tcpHandlers[port] then return port end
    end
    error("No free ephemeral port", 2)
end

--- Open a UDP socket: port nil = pick a free ephemeral one. The optional
--- handler can also be set later as sock.handler.
---   sock:send(destIp, dport, payload [, ttl])
---   sock:reply(packet, payload)      -- back to whoever sent packet
---   sock:close()
---@param port? port
---@param handler? function
---@return UdpSocket
function Stack:udp(port, handler)
    port = port or self:allocPort()
    local sock = { stack = self, port = port, handler = handler }
    self:bindUDP(port, function(packet, transport, s, iface)
        if sock.handler then sock.handler(packet, transport, s, iface) end
    end)
    function sock:send(destIp, dport, payload, ttl)
        return self.stack:sendUDP(destIp, dport, payload, self.port, ttl)
    end
    function sock:reply(packet, payload, ttl)
        return self.stack:replyUDP(packet, payload, ttl)
    end
    function sock:close() self.stack:unbindUDP(self.port) end
    return sock
end


-- Output


--- Send a packet out of an interface. While run() is active this queues it for the
--- interface's sender coroutine and returns true at once (or false + "queue full" when
--- txQueue packets are already waiting). Otherwise it sends directly: true, or
--- false + reason when the interface reported a failure (an error, or an explicit false
--- from the hardware API). Failures are counted (tx_failed) and passed to stack.onSendFailure.
---@param ifaceName string
---@param packet ippacket
---@return boolean, string?
function Stack:output(ifaceName, packet)
    local i = self.interfaces[ifaceName]
    if not i then return false, "Unknown interface " .. tostring(ifaceName) end
    if i.type == "loopback" then
        packet.mac = nil
    else
        packet.mac = self.mac
    end
    if i.type == "loopback" then return self:_transmit(i, packet) end
    if not self.txActive[ifaceName] then return self:_transmit(i, packet) end
    return self:_enqueue(i, packet)
end

---@param packet ippacket
---@return boolean, string?
function Stack:_queueLoopback(packet)
    if not self.loopbackActive then
        return self:_receiveLoopback(packet)
    end
    if self.loopbackQueue.n >= self.txQueueMax then
        self:_count("loopback", "tx_queue_full")
        return false, "loopback queue full"
    end
    push(self.loopbackQueue, packet)
    if self.loopbackIdle then
        self.loopbackIdle = false
        os.queueEvent("stack_loopback")
    end
    return true
end

---@param raw rawpacket
---@return boolean, string?
function Stack:_receiveLoopback(raw)
    self:_count("loopback", "rx_events")
    local valid, err, packet = ipmod.validate(raw)
    if not valid then
        self:_count("loopback", "rx_invalid")
        self:_log("Invalid loopback packet: " .. tostring(err))
        return false, err
    end
    if not packet then return false, "loopback packet validation returned no packet" end
    if not isLoopbackAddress(packet.src) or not isLoopbackAddress(packet.dest) then
        self:_count("loopback", "rx_invalid")
        self:_log("Dropping loopback packet with a non-loopback source or destination")
        return false, "loopback source and destination must be in 127.0.0.0/8"
    end

    self:_log("Received loopback packet from " .. packet.src .. " to " .. packet.dest)
    self:_deliver(packet, self.interfaces.loopback)
    return true
end

function Stack:_loopbackLoop()
    self.loopbackActive = true
    while true do
        local packet
        if self.loopbackQueue.n > 0 then packet = pop(self.loopbackQueue) end
        if packet then
            self:_receiveLoopback(packet)
        else
            self.loopbackIdle = true
            os.pullEvent("stack_loopback")
            self.loopbackIdle = false
        end
    end
end

-- The actual transmission (may block the calling coroutine for a tick).
---@param i netinterface
---@param packet ippacket
---@return boolean, string?
function Stack:_transmit(i, packet)
    local ifaceName = i.name
    local ok, err = i:send(packet)
    if ok == false then -- (an interface that returns nothing counts as success)
        self:_count(ifaceName, "tx_failed", nil)
        self:_log("Send failed on " .. ifaceName .. ": " .. tostring(err))
        if self.onSendFailure then pcall(self.onSendFailure, ifaceName, packet, err) end
        return false, err
    end

    self:_count(ifaceName, "tx_packets")
    if self.statsBytes and textutils then
        local serialised, text = pcall(textutils.serialise, packet)
        if serialised then self:_count(ifaceName, "tx_bytes", #text) end
    end
    -- busiest second, so a burst that overloads a shared hub shows up even without per-packet logs
    local second = math.floor(ipmod.epochSeconds())
    local window = self.txWindow[ifaceName]
    if not window or window.second ~= second then
        window = { second = second, count = 0 }
        self.txWindow[ifaceName] = window
    end
    window.count = window.count + 1
    local counters = self.counters[ifaceName]
    if window.count > (counters.tx_peak_pps or 0) then counters.tx_peak_pps = window.count end
    if window.count > (self.reportPeak[ifaceName] or 0) then self.reportPeak[ifaceName] = window.count end
    return true
end

---@param i netinterface
---@param packet ippacket
---@return boolean, string?
function Stack:_enqueue(i, packet)
    local name = i.name
    local queue = self.txq[name]
    local fifo = isControl(packet) and queue.control or queue.bulk
    if fifo.n >= self.txQueueMax then
        self:_count(name, "tx_queue_full")
        self:_log("Transmit queue full on " .. name .. ", dropping a packet")
        if self.onSendFailure then pcall(self.onSendFailure, name, packet, "queue full") end
        return false, "queue full"
    end
    push(fifo, packet)
    local depth = queue.control.n + queue.bulk.n
    local counters = self.counters[name] or {}
    if depth > (counters.tx_queue_peak or 0) then
        self:_count(name, "tx_queue_peak", depth - (counters.tx_queue_peak or 0))
    end
    if self.txIdle[name] then -- wake the sender (it is only ever waiting while its queues are empty)
        self.txIdle[name] = false
        os.queueEvent("stack_tx")
    end
    return true
end

-- Next packet for an interface: control traffic first, but never more than 8 in a row
-- while bulk data is waiting (a ping flood must not starve everything else).
---@param name string
---@return ippacket?
function Stack:_nextTx(name)
    local queue = self.txq[name]
    if queue.control.n > 0 and not (queue.streak >= 8 and queue.bulk.n > 0) then
        queue.streak = queue.streak + 1
        return pop(queue.control)
    end
    if queue.bulk.n > 0 then
        queue.streak = 0
        return pop(queue.bulk)
    end
    return nil
end

-- The sender coroutine of one interface: the only place that waits for the hardware.
---@param i netinterface
function Stack:_txLoop(i)
    local name = i.name
    self.txq[name] = { control = newFifo(), bulk = newFifo(), streak = 0 }
    self.txActive[name] = true
    while true do
        local packet = self:_nextTx(name)
        if packet then
            self.txIdle[name] = false
            self:_transmit(i, packet)
        else
            self.txIdle[name] = true
            os.pullEvent("stack_tx") -- wake-up only: the queue is the truth
        end
    end
end

--- Originate a packet from this machine.
--- ttl is optional (defaults to stack.defaultTTL); traceroute uses it.
---@param destIp ipaddress
---@param transport anytransport
---@param ttl? integer
---@param sourceIp? ipaddress An address owned by this stack, for replies to a specific local IP.
---@return boolean, string?
function Stack:send(destIp, transport, ttl, sourceIp)
    if not ipmod.parse(destIp) then return false, "Malformed destination" end
    local ifaceName = self.routes:lookup(destIp)
    if not ifaceName then return false, "No route to " .. destIp end
    if sourceIp ~= nil and (not ipmod.parse(sourceIp) or not self:ownsAddress(sourceIp)) then
        return false, "Source address is not owned by this stack"
    end
    if sourceIp ~= nil and isLoopbackAddress(sourceIp) and ifaceName ~= "loopback" then
        return false, "Loopback source can only be used on the loopback interface"
    end
    if ifaceName == "loopback" and sourceIp ~= nil and not isLoopbackAddress(sourceIp) then
        return false, "Loopback source must be in 127.0.0.0/8"
    end
    if (self.txActive[ifaceName] or ifaceName == "loopback")
        and type(transport.payload) == "table" then
        transport.payload = copyValue(transport.payload, 0) -- it is sent later; don't share it
    end
    local srcIp = sourceIp or self.addresses[ifaceName]
        or (ifaceName == "loopback" and "127.0.0.1") or self.ip
    if ifaceName == "loopback" and not isLoopbackAddress(srcIp) then
        return false, "Loopback source must be in 127.0.0.0/8"
    end
    return self:output(ifaceName,
        ipmod.newPacket(srcIp, destIp, transport, ttl or self.defaultTTL))
end

--- Low-level send. sport is where the answer should go (0 = no reply expected);
--- normally you send through a socket (stack:udp) instead, which fills it in.
---@param destIp ipaddress
---@param dport port
---@param payload payload
---@param sport? port
---@param ttl? integer
---@param sourceIp? ipaddress
---@return boolean, string?
function Stack:sendUDP(destIp, dport, payload, sport, ttl, sourceIp)
    return self:send(destIp, {
        protocol = "UDP", sport = sport or 0, dport = dport, payload = payload,
    }, ttl, sourceIp)
end

---@param destIp ipaddress
---@param dport port
---@param packetType "DATA"|"ACK"
---@param packetId number
---@param payload payload
---@param sport? port
---@param ttl? integer
---@return boolean, string?
function Stack:sendTCP(destIp, dport, packetType, packetId, payload, sport, ttl)
    return self:send(destIp, {
        protocol = "TCP", packet_type = packetType, sport = sport or 0, dport = dport,
        packet_id = packetId, payload = payload,
    }, ttl)
end

--- Answer a packet from inside a bindUDP handler: swaps the ports.
---@param packet ippacket
---@param payload payload
---@param ttl? integer
---@return boolean, string?
function Stack:replyUDP(packet, payload, ttl)
    local sourceIp = self:ownsAddress(packet.dest) and packet.dest or nil
    return self:sendUDP(packet.src, packet.data.sport, payload, packet.data.dport, ttl, sourceIp)
end

---@param destIp ipaddress
---@param packetId number
---@param ttl? integer
---@return boolean, string?
function Stack:ping(destIp, packetId, ttl)
    return self:send(destIp, {
        protocol = "ICMP",
        payload = { type = ICMP.ECHO_REQUEST, original_dest = destIp, packet_id = packetId },
    }, ttl)
end

---@param original ippacket
---@param icmpType icmptype
function Stack:sendICMP(original, icmpType)
    local t = original.data
    -- never answer unknown senders, and never send errors about errors (loops)
    if original.src == "0.0.0.0" then return end
    -- never answer broadcasts: every machine that hears one would reply
    if original.dest == "255.255.255.255" then return end
    if t.protocol == "ICMP" and t.payload.type ~= ICMP.ECHO_REQUEST
        and t.payload.type ~= ICMP.ECHO_REPLY then
        return
    end
    self:_log("Sending ICMP type " .. icmpType .. " back to " .. original.src)
    local ok = self:send(original.src, {
        protocol = "ICMP",
        payload = {
            type = icmpType,
            original_dest = original.dest,
            packet_id = t.packet_id or (t.protocol == "ICMP" and t.payload.packet_id) or nil,
            -- which flow failed (for a closed port: original_dport is that port)
            original_protocol = t.protocol,
            original_sport = t.sport,
            original_dport = t.dport,
        },
    })
    if not ok then
        self:_log("No route to send ICMP back to " .. original.src)
    end
end


-- Input

--- @param pck ippacket
--- @return string
local function describe(pck)
    local t = pck.data
    local base = pck.src .. " to " .. pck.dest
    if t.protocol == "TCP" then
        return "TCP packet from " .. base .. " on port " .. t.sport .. "=>" .. t.dport ..
            " with type " .. t.packet_type .. " and ID " .. t.packet_id
    elseif t.protocol == "UDP" then
        return "UDP packet from " .. base .. " on port " .. t.sport .. "=>" .. t.dport
    end
    return "ICMP packet from " .. base .. " with type " .. t.payload.type
end

---@param iface netinterface
---@param pck ippacket
---@param expected string?
function Stack:_spoof(iface, pck, expected)
    self:_count(iface.name, "rx_spoofed")
    self:_log("!!!!!!!!!!!!!!!!!!!!!!!!!!!")
    self:_log("IP Spoofing detected on interface " .. iface.name)
    self:_log("Packet claims to be from: " .. pck.src)
    self:_log("But that subnet belongs on: " .. tostring(expected or "Unknown"))
    self:_log("!!!!!!!!!!!!!!!!!!!!!!!!!!")
end

--- Handle one raw packet that arrived on iface.
---@param iface netinterface
---@param raw rawpacket
function Stack:input(iface, raw)
    -- Our own transmission heard back (shared radio channel, loops): ignore it. Checked
    -- before validating, because that is the expensive part.
    if type(raw) == "table" and raw.mac == self.mac then
        self:_count(iface.name, "rx_own")
        return
    end

    -- 1. Validate first. Nothing touches the packet before this passes.
    local valid, err, pck = ipmod.validate(raw)
    if not valid then
        self:_count(iface.name, "rx_invalid")
        local src = type(raw) == "table" and tostring(raw.src) or "unknown"
        local dest = type(raw) == "table" and tostring(raw.dest) or "unknown"
        self:_log("Invalid packet received from " .. src .. " to " .. dest)
        self:_log("Error: " .. err)
        return
    end
    if not pck then return end
    if iface.type ~= "loopback" and isLoopbackAddress(pck.dest) then
        self:_count(iface.name, "rx_not_for_us")
        self:_log("Dropping externally received packet for a loopback address")
        return
    end
    local hasIp = pck.src ~= "0.0.0.0"

    -- 2. Ingress filtering (IP Spoofing Protection)
    if hasIp then
        if self:ownsAddress(pck.src) then
            self:_spoof(iface, pck, "this machine")
            return
        end
        local ingressMode = self.ingressInterfaces[iface.name] or self.ingressDefault
        if ingressMode ~= "off" then
            local expected = self.routes:lookup(pck.src)
            local invalidSource = ingressMode == "strict" and expected ~= iface.name
                or ingressMode == "loose" and expected == nil
            if invalidSource then
                self:_spoof(iface, pck, expected)
                return
            end
        end
    end

    -- Machines without an address may only broadcast (DHCP). Anything else from
    -- 0.0.0.0 would skip both ingress filtering and the neighbor table.
    if not hasIp and pck.dest ~= "255.255.255.255" then
        self:_count(iface.name, "rx_unconfigured")
        self:_log("Dropping packet from unconfigured source to " .. pck.dest)
        return
    end

    -- 3. Neighbor learning (mac is the previous hop's MAC)
    if hasIp and pck.mac then
        local ok = self.neighbors:learn(pck.mac, pck.src, iface.name)
        if not ok then
            self:_count(iface.name, "rx_neighbor_full")
            self:_log("ARP OVERFILL")
            self:sendICMP(pck, ICMP.TABLE_FULL)
            return
        end
    end

    self:_log("Received " .. describe(pck))

    -- 4. Local delivery or forwarding
    if self:ownsAddress(pck.dest) then
        if self.nat and self.nat:handleReturn(pck, iface) then return end
        self:_deliver(pck, iface)
    elseif pck.dest == "255.255.255.255" then
        if pck.data.protocol == "UDP" then
            self:_deliver(pck, iface)
        else
            self:_count(iface.name, "rx_not_for_us")
            self:_log("Dropping unsupported broadcast packet")
        end
    elseif self.forwarding then
        self:_forward(pck, iface)
    else
        self:_count(iface.name, "rx_not_for_us")
        self:_log("Dropping packet for " .. pck.dest .. " (forwarding disabled)")
    end
end

---@param pck ippacket
---@param iface netinterface
function Stack:_forward(pck, iface)
    -- DHCP clients may only travel as far as their lease says (opt-in: dhcp.enforce_ttl)
    if self.dhcpServer then
        local cap = self.dhcpServer:ttlCap(pck.src)
        if cap and pck.ttl > cap then pck.ttl = cap end
    end
    pck.ttl = pck.ttl - 1
    if pck.ttl <= 0 then
        self:_count(iface.name, "ttl_expired")
        self:_log("Dropping packet from " .. pck.src .. " to " .. pck.dest ..
            " due to TTL expiration.")
        self:sendICMP(pck, ICMP.TIME_EXCEEDED)
        return
    end
    local nextHop, destinationRoute = self.routes:lookup(pck.dest)
    if nextHop == nil then
        self:_count(iface.name, "no_route")
        self:sendICMP(pck, ICMP.DEST_UNREACHABLE)
        return
    end
    -- Back out of the interface it came in on? On a shared medium (radio) everyone in
    -- range already heard it, and re-sending doubles the load or starts a loop, so those
    -- interfaces don't hairpin unless configured as a repeater (hairpin = true).
    if nextHop == iface.name and iface.hairpin == false then
        self:_count(iface.name, "hairpin_dropped")
        return
    end
    if self.firewall and not self.firewall:allows(pck, destinationRoute) then
        self:_count(iface.name, "firewall_denied")
        self:_log("Firewall denied " .. pck.data.protocol .. " traffic from " .. pck.src ..
            " to " .. pck.dest .. " via " .. tostring(nextHop))
        return
    end
    if self.nat then
        if self.nat:isLanIface(iface.name) and self.nat:isWanIface(nextHop) then
            if not self.nat:translateOut(pck) then
                self:_count(iface.name, "nat_no_port")
                return
            end
            self:_count(iface.name, "nat_out")
        elseif self.nat:isWanIface(iface.name) then
            if not self.nat:translateIn(pck) then
                self:_count(iface.name, "nat_no_flow")
                return
            end
        end
    end
    self:_log("Routing packet from " .. pck.src .. " to " .. pck.dest ..
        " via " .. tostring(nextHop))
    self:_count(iface.name, "forwarded")
    self:output(nextHop, pck)
end

---@param pck ippacket
---@param iface netinterface
function Stack:_deliver(pck, iface)
    self:_count(iface.name, "delivered")
    local t = pck.data
    if t.protocol == "TCP" then
        -- Per port handling inside each handler.
        -- Handle local TCP services, such as SSH.
        local h = self.tcpHandlers[t.dport]
        if h then
            h(pck, t, self)
        else
            self:_count(iface.name, "closed_port")
            self:sendICMP(pck, ICMP.DEST_UNREACHABLE)
        end
    elseif t.protocol == "UDP" then
        -- Handle local UDP services, such as DHCP.
        if t.dport == 67 and self.dhcpServer then
            self.dhcpServer:handle(pck, t, iface)
            return
        end
        local h = self.udpHandlers[t.dport]
        if h then
            h(pck, t, self, iface)
        else
            self:_count(iface.name, "closed_port")
            self:sendICMP(pck, ICMP.DEST_UNREACHABLE)
        end
    else
        -- Handle local ICMP diagnostics.
        if t.payload.type == ICMP.ECHO_REQUEST then
            self:send(pck.src, {
                protocol = "ICMP",
                payload = {
                    type = ICMP.ECHO_REPLY,
                    original_dest = pck.dest,
                    packet_id = t.payload.packet_id,
                },
            })
        elseif self.icmpHandler then
            self.icmpHandler(pck, t, self)
        end
    end
end


-- Event loop


--- Offer an event to every interface. Returns true if it was dealt with: an interface
--- claimed it, or it was a network message no interface wants (another radio channel, a
--- pin that isn't ours), which is counted as rx_unclaimed and dropped. Only other events
--- (timers, keys, ...) return false, and those go to stack.onEvent.
---@param ev table
---@return boolean
function Stack:handleEvent(ev)
    for _, i in ipairs(self.ifaceList) do
        local matched, raw, reason = i:receive(ev)
        ---@cast raw rawpacket
        if matched then
            self:_count(i.name, "rx_events")
            if raw == nil and reason then
                self:_count(i.name, "rx_" .. reason) -- e.g. rx_filtered
            else
                self:input(i, raw)
            end
            return true
        end
    end
    if ev[1] == "cee_radio_message" or ev[1] == "cee_message" or ev[1] == "modem_message" then
        self:_count("-", "rx_unclaimed")
        return true
    end
    return false
end

function Stack:sweep()
    if self.nat then self.nat:sweep() end
    self.neighbors:sweep(function(mac, entry)
        self:_log("ARP entry for MAC: " .. mac .. " with IP: " .. tostring(entry.ip) .. " expired.")
    end)

    -- periodic statistics: what changed since the last line (opts.statsInterval)
    if self.statsInterval and self.statsInterval > 0 then
        local t = ipmod.epochSeconds()
        if t >= self.nextStatsAt then
            local snapshot = self:stats()
            for _, line in ipairs(self:statsLines(self.lastReport, snapshot)) do
                self.statsLog(line)
            end
            local hardware = snapshot.hardware
            local before = self.lastReport.hardware
            if hardware and hardware.dropped and hardware.dropped ~= (before and before.dropped or 0) then
                self.statsLog("[stats] cee dropped=" .. hardware.dropped .. " queued=" .. tostring(hardware.queued))
            end
            self.lastReport = snapshot
            self.reportPeak = {}
            self.nextStatsAt = t + self.statsInterval
        end
    end
end

--- Blocking main loop: receive and loopback workers, one sender per hardware interface,
--- and registered workers.
--- Add interfaces and workers BEFORE calling run(). The neighbor table is swept on a timer,
--- so a quiet network still expires entries (and busy ones don't re-scan on every event).
function Stack:run()
    local functions = {
        function() self:_rxLoop() end,
        function() self:_loopbackLoop() end,
    }
    for _, i in ipairs(self.ifaceList) do
        if i.type ~= "loopback" then
            functions[#functions + 1] = function() self:_txLoop(i) end
        end
    end
    for _, worker in ipairs(self.workers) do
        functions[#functions + 1] = worker
    end
    local ok, err = pcall(parallel.waitForAny, unpack(functions))
    self.txActive, self.txIdle = {}, {}
    self.loopbackActive, self.loopbackIdle = false, false
    if not ok then error(err, 0) end
end

--- The receive side. It must never wait for the hardware, so everything it triggers
--- (forwarding, ICMP, DHCP replies, service replies) goes through stack:output's queue.
function Stack:_rxLoop()
    local timer = os.startTimer(self.sweepInterval)
    while true do
        local ev = { os.pullEvent() }
        if self.logEvents then
            local ok, serialized = pcall(textutils.serialise, ev, { compact = true })
            if ok then
                print("[event] " .. serialized)
            else
                print("[event] " .. tostring(ev[1]) .. " (serialization failed: "
                    .. tostring(serialized) .. ")")
            end
        end
        if ev[1] == "timer" and ev[2] == timer then
            self:sweep()
            timer = os.startTimer(self.sweepInterval)
        elseif ev[1] == "timer" and self.dhcpClient and ev[2] == self.dhcpClient.timer then
            self.dhcpClient:renew()
        elseif ev[1] == "stack_loopback" then
            -- The loopback worker consumes this wake-up and delivers its queue.
        elseif not self:handleEvent(ev) and self.onEvent then
            self.onEvent(ev)
        end
    end
end

---@param worker fun()
function Stack:addWorker(worker)
    assert(type(worker) == "function", "worker must be a function")
    self.workers[#self.workers + 1] = worker
end

return Stack
