local ip = require("net.ip")
---@class DhcpServerConfig
---@field enabled? boolean
---@field subnet? cidr
---@field start_ip? ipaddress
---@field end_ip? ipaddress
---@field pool? "routes"
---@field gateway? ipaddress
---@field server_id? ipaddress
---@field dns? ipaddress
---@field ttl? integer
---@field lease_time? integer
---@field excluded_ips? ipaddress[]
---@field interfaces? string[]
---@field scopes? DhcpServerConfig[]
---@field max_leases? integer
---@field max_pending_offers? integer
---@field enforce_ttl? boolean
---@field max_route_candidates? integer

---@class DhcpClientOptions
---@field timeout? number
---@field iface? string

---@class DhcpCandidate
---@field ip ipaddress
---@field n integer Numeric form, for sorting
---@field subnet cidr

---@class DhcpLease
---@field action "OFFER"|"ACK"|"NAK"
---@field xid number|string
---@field yiaddr ipaddress
---@field server_id ipaddress
---@field lease_time integer
---@field subnet cidr
---@field gateway ipaddress
---@field dns ipaddress
---@field ttl integer

---@class DhcpServerLease
---@field ip ipaddress
---@field subnet cidr
---@field iface string
---@field expires number
---@field pending? boolean

---@class DhcpMessage
---@field action "DISCOVER"|"OFFER"|"REQUEST"|"ACK"|"NAK"|"RELEASE"
---@field xid number|string
---@field yiaddr? ipaddress
---@field server_id? ipaddress
---@field requested_ip? ipaddress
---@field lease_time? integer
---@field subnet? cidr
---@field gateway? ipaddress
---@field dns? ipaddress
---@field ttl? integer

---@class DhcpRequest
---@field action "DISCOVER"|"REQUEST"|"RELEASE"
---@field xid number|string
---@field server_id? ipaddress
---@field requested_ip? ipaddress

---@class DhcpResponse
---@field action "OFFER"|"ACK"|"NAK"
---@field xid number|string
---@field yiaddr? ipaddress
---@field server_id? ipaddress
---@field lease_time? integer
---@field subnet? cidr
---@field gateway? ipaddress
---@field dns? ipaddress
---@field ttl? integer

---@class DhcpClient
---@field stack Stack
---@field xid integer
---@field initial boolean true = still discovering (OFFER expected)
---@field acquired boolean
---@field baseTTL integer Stack's default TTL before the lease overrode it
---@field timer? number
---@field lease? DhcpResponse
---@field leaseExpires? number
---@field server_id? ipaddress
---@field offered_ip? ipaddress
---@field _schedule fun(self: DhcpClient, delay: number)
---@field _discover fun(self: DhcpClient): boolean, string?
---@field _request fun(self: DhcpClient): boolean, string?
---@field renew fun(self: DhcpClient)

---@class DhcpServer
---@field stack Stack
---@field routePool boolean
---@field maxRouteCandidates integer
---@field excludedIps table<ipaddress, boolean>
---@field allowedIfaces? table<string, boolean>
---@field first? integer
---@field last? integer
---@field subnet? cidr
---@field gateway ipaddress
---@field serverId ipaddress
---@field dns ipaddress
---@field maxLeases integer
---@field maxPending integer
---@field leaseTime integer
---@field ttl integer
---@field enforceTTL boolean
---@field leases table<macaddress, DhcpServerLease>
---@field cache table<string, {version: integer, list: DhcpCandidate[]}>
---@field scopes? DhcpServer[]
---@field scopeByIface? table<string, DhcpServer>
local dhcp = {
    BROADCAST = "255.255.255.255",
    SERVER_PORT = 67,
    CLIENT_PORT = 68,
}

local function now()
    if os.epoch then return os.epoch("utc") / 1000 end
    return os.clock()
end

local function integer(value, minimum, maximum)
    return type(value) == "number" and value % 1 == 0
        and value >= minimum and value <= maximum
end

-- Server config (all optional unless noted):
--   subnet, start_ip, end_ip   explicit pool (when pool ~= "routes")
--   pool = "routes"            candidates come from the routing table instead
--   gateway, dns, ttl, lease_time, excluded_ips
--   interfaces                 list of interface names DHCP is served on
--                              (omit = every interface, including radio)
--   scopes                     list of independent configurations, each with
--                              its own non-empty interfaces list
--   max_leases                 defaults to min(pool, 64, the neighbor table size)
--   max_pending_offers         offers per interface that haven't been confirmed
--                              yet (default 8), limits lease-starvation floods
--   ttl                        1 or 2: clients apply it as their default TTL, so
--                              their packets only travel that many hops
--   enforce_ttl                true = also clamp the TTL of packets FROM leased
--                              addresses when this router forwards them (a client
--                              can't be trusted to keep to its lease); default false
---@param stack Stack
---@param config DhcpServerConfig
---@return DhcpServer
function dhcp.newServer(stack, config)
    assert(type(config) == "table", "DHCP server configuration must be a table")
    if config.scopes ~= nil then
        assert(type(config.scopes) == "table" and #config.scopes > 0,
            "dhcp.scopes must be a non-empty list")
        local manager = {
            stack = stack,
            scopes = {},
            scopeByIface = {},
        }
        local neighborLimit = stack.neighbors and stack.neighbors.max or 64
        manager.maxLeases = config.max_leases or math.min(64, neighborLimit)
        assert(integer(manager.maxLeases, 1, 4096), "Invalid DHCP max_leases")
        for index, scopeConfig in ipairs(config.scopes) do
            assert(type(scopeConfig) == "table", "dhcp.scopes entries must be tables")
            assert(type(scopeConfig.interfaces) == "table" and #scopeConfig.interfaces > 0,
                "dhcp.scopes[" .. index .. "].interfaces must be a non-empty list")
            ---@type DhcpServerConfig
            local merged = {}
---@diagnostic disable-next-line: no-unknown
            for key, value in pairs(config) do
---@diagnostic disable-next-line: no-unknown
                if key ~= "scopes" and key ~= "interfaces" then merged[key] = value end
            end
---@diagnostic disable-next-line: no-unknown
            for key, value in pairs(scopeConfig) do merged[key] = value end
            merged.server_id = scopeConfig.server_id or scopeConfig.gateway
                or config.server_id or config.gateway or stack.ip
            local scope = dhcp.newServer(stack, merged)
            for _, ifaceName in ipairs(scopeConfig.interfaces) do
                assert(type(ifaceName) == "string" and ifaceName ~= "",
                    "dhcp.scopes[" .. index .. "].interfaces entries must be names")
                assert(not manager.scopeByIface[ifaceName],
                    "DHCP interface '" .. ifaceName .. "' is assigned to multiple scopes")
---@diagnostic disable-next-line: no-unknown
                manager.scopeByIface[ifaceName] = scope
            end
---@diagnostic disable-next-line: no-unknown
            manager.scopes[#manager.scopes + 1] = scope
        end
        return setmetatable(manager, { __index = dhcp })
    end

    local routePool = config.pool == "routes"
---@diagnostic disable-next-line: no-unknown
    local first, last, network, prefix
    if not routePool then
        first = ip.parse(config.start_ip)
        last = ip.parse(config.end_ip)
        network, prefix = ip.parseCIDR(config.subnet)
        assert(first ~= nil and last ~= nil and network ~= nil and prefix ~= nil,
            "Invalid DHCP address pool or subnet")
        assert(first and last and first <= last, "Invalid DHCP address pool")
        assert(network and prefix < 31, "Invalid DHCP subnet")

        local subnetSize = 2 ^ (32 - prefix)
        local subnetNetwork = network - network % subnetSize
        local broadcast = subnetNetwork + subnetSize - 1
        assert(ip.inSubnet(first, network, prefix) and ip.inSubnet(last, network, prefix)
            and first > subnetNetwork and last < broadcast,
            "DHCP pool must be inside the subnet and exclude network/broadcast addresses")
        assert(last - first < 4096, "DHCP pool may contain at most 4096 addresses")
    end

    local stackAddress = ip.parse(stack.ip)
    assert(stackAddress, "Invalid DHCP server address")
    local gateway = config.gateway or stack.ip
    local gatewayAddress = ip.parse(gateway)
    assert(gatewayAddress, "Invalid DHCP gateway address")
    local serverId = config.server_id or stack.ip
    local serverIdAddress = ip.parse(serverId)
    assert(serverIdAddress, "Invalid DHCP server identifier")
    if not routePool then
        assert(not (serverIdAddress >= first and serverIdAddress <= last)
            and not (gatewayAddress >= first and gatewayAddress <= last)
            and not (stackAddress >= first and stackAddress <= last),
            "DHCP pool must not include the server address")
    end
    local dns = config.dns or gateway
    assert(ip.parse(dns), "Invalid DHCP DNS address")

    local maxRouteCandidates = config.max_route_candidates or 4096
    assert(integer(maxRouteCandidates, 1, 4096), "max_route_candidates must be 1..4096")
    ---@type table<ipaddress, boolean>
    local excludedIps = {}
    for _, address in ipairs(config.excluded_ips or {}) do
        assert(ip.parse(address), "Invalid DHCP excluded IP: " .. tostring(address))
        excludedIps[address] = true
    end

    ---@type table<string, boolean>?
    local allowedIfaces
    if config.interfaces ~= nil then
        assert(type(config.interfaces) == "table", "dhcp.interfaces must be a list of interface names")
        allowedIfaces = {}
        for _, name in ipairs(config.interfaces) do
            assert(type(name) == "string", "dhcp.interfaces must only contain interface names")
            allowedIfaces[name] = true
        end
    end

    local poolSize = routePool and maxRouteCandidates or last - first + 1
    -- more leases than the neighbor table can hold would hand out addresses
    -- that then can't talk (the table refuses new MACs once it is full)
    local neighborLimit = stack.neighbors and stack.neighbors.max or 64
    local maxLeases = config.max_leases or math.min(poolSize, 64, neighborLimit)
    local maxPending = config.max_pending_offers or 8
    local leaseTime = config.lease_time or 3600
    local ttl = config.ttl or 64
    assert(integer(maxLeases, 1, poolSize), "Invalid DHCP max_leases")
    assert(integer(maxPending, 1, 256), "dhcp.max_pending_offers must be 1..256")
    assert(integer(leaseTime, 60, 604800), "DHCP lease_time must be 60..604800 seconds")
    assert(integer(ttl, 1, 255), "DHCP ttl must be 1..255") -- an artifact from a greater ere
    assert(config.enforce_ttl == nil or type(config.enforce_ttl) == "boolean",
        "dhcp.enforce_ttl must be true or false")
    if maxLeases > neighborLimit then
        print("WARNING: dhcp.max_leases (" .. maxLeases .. ") is larger than the neighbor table ("
            .. neighborLimit .. "); clients beyond that get an address but no connectivity.")
    end

    return setmetatable({
        stack = stack,
        routePool = routePool,
        maxRouteCandidates = maxRouteCandidates,
        excludedIps = excludedIps,
        allowedIfaces = allowedIfaces,
        first = first,
        last = last,
        subnet = config.subnet,
        gateway = gateway,
        serverId = serverId,
        dns = dns,
        maxLeases = maxLeases,
        maxPending = maxPending,
        leaseTime = leaseTime,
        ttl = ttl,
        enforceTTL = config.enforce_ttl == true,
        leases = {},
        cache = {}, -- ifaceName => { version = routes.version, list = candidates }
    }, { __index = dhcp })
end

-- The TTL a packet from address may carry, if it belongs to a confirmed lease
-- and enforcement is on (nil = no limit).
---@param address ipaddress
---@return integer | nil
function dhcp:ttlCap(address)
    if self.scopes then
        for _, scope in ipairs(self.scopes) do
            local ttl = scope:ttlCap(address)
            if ttl then return ttl end
        end
        return nil
    end
    if not self.enforceTTL then return nil end
    for _, lease in pairs(self.leases) do
        if lease.ip == address and not lease.pending then return self.ttl end
    end
    return nil
end

function dhcp:_expire()
    local current = now()
    for mac, lease in pairs(self.leases) do
        if lease.expires <= current then self.leases[mac] = nil end
    end
end

---@param address ipaddress
---@param exceptMac macaddress
---@return boolean
function dhcp:_inUse(address, exceptMac)
    for mac, lease in pairs(self.leases) do
        if mac ~= exceptMac and lease.ip == address then return true end
    end
    return false
end

---@param address ipaddress
---@param exceptMac macaddress
---@return boolean
function dhcp:_neighborInUse(address, exceptMac)
    local current = os.epoch and os.epoch("local")
    for mac, entry in pairs(self.stack.neighbors.entries) do
        if mac ~= exceptMac and entry.ip == address
            and (not current or not entry.expires or entry.expires > current) then
            return true
        end
    end
    return false
end

-- Every address that is leased or seen on the network, as a set (built once per
-- allocation instead of scanning the lease/neighbor tables for every candidate).

---@param exceptMac macaddress
---@return table
function dhcp:_usedAddresses(exceptMac)
        ---@type table<ipaddress, boolean>
        local used = {}
    for mac, lease in pairs(self.leases) do
        if mac ~= exceptMac then used[lease.ip] = true end
    end
    local current = os.epoch and os.epoch("local")
    for mac, entry in pairs(self.stack.neighbors.entries) do
        if mac ~= exceptMac and (not current or not entry.expires or entry.expires > current) then
            used[entry.ip] = true
        end
    end
    return used
end

function dhcp:_pendingCount(ifaceName)
    local count = 0
    for _, lease in pairs(self.leases) do
        if lease.pending and lease.iface == ifaceName then count = count + 1 end
    end
    return count
end

---@param ifaceName string
---@return DhcpCandidate[]
function dhcp:_buildCandidates(ifaceName)
    --- @type DhcpCandidate[]
    local candidates = {}
    if self.routePool then
        --- @type table<string, boolean>
        local seen = {}
        for _, route in ipairs(self.stack.routes:toList()) do
            local network, prefix = ip.parseCIDR(route.cidr)
            if prefix >= 16 and route.iface == ifaceName
                and #candidates < self.maxRouteCandidates then
                local addressCount = 2 ^ (32 - prefix)
                local first = network
                local last = network + addressCount - 1
                if prefix < 31 then first, last = first + 1, last - 1 end

                for address = first, last do
                    if #candidates >= self.maxRouteCandidates then break end
                    local candidate = ip.tostring(address)
                    local routedIface, selectedRoute = self.stack.routes:lookup(candidate)
                    if candidate ~= self.gateway and candidate ~= self.serverId
                        and candidate ~= self.stack.ip
                        and not self.excludedIps[candidate]
                        and not seen[candidate] and routedIface == ifaceName and selectedRoute ~= nil then
                        seen[candidate] = true
                        candidates[#candidates + 1] = {
                            ip = candidate,
                            n = address,
                            subnet = ip.tostring(selectedRoute.net) .. "/" .. selectedRoute.prefix,
                        }
                    end
                end
            end
        end
        table.sort(candidates, function(a, b) return a.n < b.n end)
    else
        for address = self.first, self.last do
            local candidate = ip.tostring(address)
            if not self.excludedIps[candidate]
                and self.stack.routes:lookup(candidate) == ifaceName then
                candidates[#candidates + 1] = { ip = candidate, n = address, subnet = self.subnet }
            end
        end
    end
    return candidates
end

-- Candidate addresses for an interface. Building them walks up to 4096
-- addresses with a route lookup each, so the result is cached and only rebuilt
-- when the routing table changes.

---@param ifaceName string
---@return DhcpCandidate[]
function dhcp:_candidates(ifaceName)
    local version = self.stack.routes.version
    local cached = self.cache[ifaceName]
    if cached and cached.version == version then return cached.list end
    local list = self:_buildCandidates(ifaceName)
    self.cache[ifaceName] = { version = version, list = list }
    return list
end


---@param mac macaddress
---@param ifaceName string
---@return (DhcpServerLease | nil) | (DhcpCandidate | nil)
function dhcp:_allocate(mac, ifaceName)
    local candidates = self:_candidates(ifaceName)
    local used = self:_usedAddresses(mac)
    local current = self.leases[mac]
    if current and current.iface == ifaceName and not used[current.ip] then
        for _, candidate in ipairs(candidates) do
            if candidate.ip == current.ip then return current end
        end
    end

    if not current then
        local count = 0
        for _ in pairs(self.leases) do count = count + 1 end
        if count >= self.maxLeases then return nil end
    end

    for _, candidate in ipairs(candidates) do
        if not used[candidate.ip] then return candidate end
    end
end


---@param iface netinterface
---@param message any
---@param xid string|number
function dhcp:_reply(iface, message, xid)
    message.xid = xid
    local packet = ip.newPacket(self.serverId, dhcp.BROADCAST, {
        protocol = "UDP",
        sport = dhcp.SERVER_PORT,
        dport = dhcp.CLIENT_PORT,
        payload = message,
    }, self.ttl)
    self.stack:output(iface.name, packet)
end

---@param packet ippacket
---@param transport anytransport
---@param iface netinterface
function dhcp:handle(packet, transport, iface)
    if self.scopes then
        local scope = self.scopeByIface[iface.name]
        if not scope then return end

        local request = transport.payload
        if transport.sport == dhcp.CLIENT_PORT and type(request) == "table"
            and (type(request.xid) == "number" or type(request.xid) == "string")
            and request.action == "DISCOVER" and packet.mac ~= nil
            and ip.validMAC(packet.mac) then
            for _, configuredScope in ipairs(self.scopes) do
                configuredScope:_expire()
            end

            local leaseCount = 0
            local movingLease = false
            for _, configuredScope in ipairs(self.scopes) do
                for _ in pairs(configuredScope.leases) do leaseCount = leaseCount + 1 end
                if configuredScope ~= scope and configuredScope.leases[packet.mac] then
                    movingLease = true
                end
            end
            if not scope.leases[packet.mac] and not movingLease and leaseCount >= self.maxLeases then
                self.stack:_log("DHCP lease limit reached, ignoring DISCOVER from " .. packet.mac)
                return
            end
            scope:handle(packet, transport, iface)
            if movingLease and scope.leases[packet.mac] then
                for _, configuredScope in ipairs(self.scopes) do
---@diagnostic disable-next-line: no-unknown
                    if configuredScope ~= scope then configuredScope.leases[packet.mac] = nil end
                end
            end
            return
        end
        scope:handle(packet, transport, iface)
        return
    end
    if self.allowedIfaces and not self.allowedIfaces[iface.name] then return end
    if transport.sport ~= dhcp.CLIENT_PORT then return end -- requests come FROM port 68
    local request = transport.payload
    if type(request) ~= "table" or (type(request.xid) ~= "number"
        and type(request.xid) ~= "string") or not ip.validMAC(packet.mac) then
        return
    end
    ---@cast request DhcpRequest

    local mac = packet.mac
    if not mac then return end
    self:_expire()

    if request.action == "DISCOVER" then
        -- Unconfirmed offers hold an address for 30 s. Capped them per interface so a
        -- flood of DISCOVERs with random MACs can't tie up the whole pool.
        if not self.leases[mac] and self:_pendingCount(iface.name) >= self.maxPending then
            self.stack:_log("Too many pending DHCP offers on " .. iface.name
                .. ", ignoring DISCOVER from " .. mac)
            return
        end
        local candidate = self:_allocate(mac, iface.name)
        if not candidate then
            self.stack:_log("No DHCP address available on interface " .. iface.name
                .. " for MAC " .. mac)
            return
        end
        self.leases[mac] = {
            ip = candidate.ip, subnet = candidate.subnet,
            iface = iface.name, expires = now() + 30, pending = true,
        }
        self:_reply(iface, {
            action = "OFFER", yiaddr = candidate.ip, server_id = self.serverId,
            lease_time = self.leaseTime, subnet = candidate.subnet,
            gateway = self.gateway, dns = self.dns, ttl = self.ttl,
        }, request.xid)
    elseif request.action == "REQUEST" then
        if request.server_id and request.server_id ~= self.serverId then return end
        local address = request.requested_ip
        if not address then return end
        local lease = self.leases[mac]
        if not lease or lease.iface ~= iface.name or lease.ip ~= address or not ip.parse(address)
            or self.stack.routes:lookup(address) ~= iface.name
            or self:_inUse(address, mac) or self:_neighborInUse(address, mac) then
            self:_reply(iface, { action = "NAK", server_id = self.serverId }, request.xid)
            return
        end

        lease.pending = nil
        lease.expires = now() + self.leaseTime
        self:_reply(iface, {
            action = "ACK", yiaddr = address, server_id = self.serverId,
            lease_time = self.leaseTime, subnet = lease.subnet,
            gateway = self.gateway, dns = self.dns, ttl = self.ttl,
        }, request.xid)
    elseif request.action == "RELEASE" then
        local lease = self.leases[mac]
        if lease and (not request.requested_ip or lease.ip == request.requested_ip) then
            self.leases[mac] = nil
        end
    end
end

-- Request an address and set stack.ip. Blocks until it has one (or errors).
-- The lease is then renewed automatically while stack:run() is running, and
-- dropped (ip back to 0.0.0.0, new discovery) if the server never answers.
---@param stack Stack
---@param options? DhcpClientOptions
---@return DhcpResponse
function dhcp.acquire(stack, options)
    options = options or {}
    local timeout = options.timeout or 10
    assert(type(timeout) == "number" and timeout > 0 and timeout <= 120,
        "DHCP timeout must be between 0 and 120 seconds")

    local oldHandler = stack.udpHandlers[dhcp.CLIENT_PORT]
    ---@type DhcpClient
---@diagnostic disable-next-line: missing-fields
    local client = {
        stack = stack,
        xid = math.random(1, 2147483647),
        initial = true,
        acquired = false,
        baseTTL = stack.defaultTTL, -- restored when the lease is lost
    }

    function client:_schedule(delay)
        if self.timer and os.cancelTimer then os.cancelTimer(self.timer) end
        self.timer = os.startTimer(delay)
    end

    -- _discover/_request return the send result instead of raising errors, so a
    -- failed send during renewal can't kill the stack's event loop.
    function client:_discover()
        self.xid = math.random(1, 2147483647)
        self.initial = true
        self.server_id = nil
        self.offered_ip = nil
        return self.stack:sendUDP(dhcp.BROADCAST, dhcp.SERVER_PORT, {
            action = "DISCOVER", xid = self.xid,
        }, dhcp.CLIENT_PORT)
    end

    function client:_request()
        self.xid = math.random(1, 2147483647)
        if not self.initial then self:_schedule(30) end
        return self.stack:sendUDP(dhcp.BROADCAST, dhcp.SERVER_PORT, {
            action = "REQUEST", xid = self.xid,
            requested_ip = self.offered_ip, server_id = self.server_id,
        }, dhcp.CLIENT_PORT)
    end

    -- Timer callback: renew the lease, or start over if it already expired.
    function client:renew()
        if self.lease and self.leaseExpires and now() >= self.leaseExpires then
            print("DHCP lease expired, requesting a new address.")
            self.lease, self.leaseExpires = nil, nil
            self.stack.ip = "0.0.0.0"
            self.stack.dhcpLease = nil
            self.stack.defaultTTL = self.baseTTL
        end
        self:_schedule(30) -- retry timer, a successful ACK replaces it
        ---@type boolean, string?
        local ok, err
        if self.lease then
            self.server_id = self.lease.server_id
            self.offered_ip = self.lease.yiaddr
            self.initial = false
            ok, err = self:_request()
        else
            ok, err = self:_discover()
        end
        if not ok then
            self.stack:_log("DHCP send failed: " .. tostring(err))
        end
    end

    stack:unbindUDP(dhcp.CLIENT_PORT) -- (oldHandler, if any, is called after a successful ACK)
    stack:bindUDP(dhcp.CLIENT_PORT, function(packet, transport, currentStack, iface)
        ---@type DhcpResponse
        local response = transport.payload
        if type(response) ~= "table" or response.xid ~= client.xid then return end
        if response.action == "OFFER" and client.initial then
            if packet.src ~= response.server_id or not ip.parse(response.yiaddr)
                or not ip.parse(response.server_id) then
                return
            end
            client.server_id = response.server_id
            client.offered_ip = response.yiaddr
            client:_request()
        elseif response.action == "ACK" then
            local network, prefix = ip.parseCIDR(response.subnet)
            local address = ip.parse(response.yiaddr)
            local gateway = ip.parse(response.gateway)
            if packet.src ~= client.server_id or response.server_id ~= client.server_id
                or response.yiaddr ~= client.offered_ip or not address or not network
                or not gateway or prefix == nil or not ip.inSubnet(address, network, prefix)
                or not ip.parse(response.dns)
                or not integer(response.lease_time, 60, 604800)
                or not integer(response.ttl, 1, 255) then
                return
            end
            client.lease = response
            client.leaseExpires = now() + response.lease_time
            client.initial = false
            client.acquired = true
            currentStack.ip = response.yiaddr
            currentStack.dhcpLease = response
            currentStack.defaultTTL = response.ttl
            client:_schedule(response.lease_time / 2)
            if oldHandler then oldHandler(packet, transport, currentStack, iface) end
        elseif response.action == "NAK" then
            if not client.acquired then error("DHCP server rejected the address request") end
            client.lease, client.leaseExpires = nil, nil
            currentStack.ip = "0.0.0.0"
            currentStack.defaultTTL = client.baseTTL
            client:_discover()
            client:_schedule(30)
        end
    end)

    ---@type number|nil
    local acquireTimer
    ---@type number|nil
    local retryTimer
    local ok, err = pcall(function()
        local sent, sendErr = client:_discover()
        if not sent then error(sendErr or "Could not send DHCP discovery") end
        acquireTimer = os.startTimer(timeout)
        retryTimer = os.startTimer(3)
        while not client.lease do
            local event = { os.pullEvent() }
            if event[1] == "timer" and event[2] == acquireTimer then
                error("DHCP request timed out")
            elseif event[1] == "timer" and event[2] == retryTimer then
                -- UDP can be lost: ask again every few seconds until the timeout
                if client.offered_ip then client:_request() else client:_discover() end
                retryTimer = os.startTimer(3)
            end
            stack:handleEvent(event)
        end
    end)
    if os.cancelTimer then
        if acquireTimer then os.cancelTimer(acquireTimer) end
        if retryTimer then os.cancelTimer(retryTimer) end
    end
    if not ok then
        stack.udpHandlers[dhcp.CLIENT_PORT] = oldHandler
        error(err, 0)
    end

    stack.dhcpClient = client
    return client.lease
end

-- Give the address back so the pool doesn't fill up with dead leases.
-- (host.run calls this when the program ends for example ig)
---@param stack Stack
---@return boolean
function dhcp.release(stack)
    local client = stack.dhcpClient
    if not client or not client.lease then return false end
    if client.timer and os.cancelTimer then os.cancelTimer(client.timer) end
    stack:sendUDP(dhcp.BROADCAST, dhcp.SERVER_PORT, {
        action = "RELEASE", xid = client.xid, requested_ip = client.lease.yiaddr,
    }, dhcp.CLIENT_PORT)
    client.lease, client.leaseExpires = nil, nil
    stack.ip = "0.0.0.0"
    stack.dhcpLease = nil
    stack.defaultTTL = client.baseTTL
    stack.dhcpClient = nil
    return true
end

return dhcp
