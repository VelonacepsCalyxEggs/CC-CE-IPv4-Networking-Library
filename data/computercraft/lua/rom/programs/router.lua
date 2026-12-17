---@diagnostic disable: assign-type-mismatch, param-type-mismatch
local iface = require("net.iface")
local route = require("net.route")
local config = require("net.config")
local Stack = require("net.stack")

local CONFIG_PATH = "router_config.json"

local hubList = cee.listHubs() or {}
table.sort(hubList, function(a, b) return tostring(a.id) < tostring(b.id) end)

local localPins = {}
for _, pin in ipairs({ 1, 3 }) do
    local ok = pcall(cee.send, pin, "")
---@diagnostic disable-next-line: no-unknown
    if ok then localPins[#localPins + 1] = pin end
end

---@class WiredInterfaceRouterConfigEntry
---@field name string
---@field hub integer?
---@field pin integer

---@type WiredInterfaceRouterConfigEntry[]
local defaultWired = {}
for hubIndex, hub in ipairs(hubList) do
    for pin = 3, 6 do
        cee.claimHubPin(hub.id, pin)
        local name = hubIndex == 1 and ("pin" .. pin)
            or ("hub" .. tostring(hub.id) .. "_pin" .. pin)
        defaultWired[#defaultWired + 1] = { name = name, hub = hub.id, pin = pin }
    end
end
for _, pin in ipairs(localPins) do
    defaultWired[#defaultWired + 1] = { name = "local_pin" .. pin, pin = pin }
end

local function peripheralLocation(hub, pin)
    if hub ~= nil then return { hub, pin } end
    return pin
end

local function locationLabel(hub, pin)
    if hub ~= nil then return "hub " .. tostring(hub) .. ", pin " .. tostring(pin) end
    return "local pin " .. tostring(pin)
end

local function hasDuplexRadio(location)
    local ok, peripherals = pcall(cee.getPeripherals, location)
    if not ok or type(peripherals) ~= "table" then return false end
    for _, attached in ipairs(peripherals) do
        if type(attached.hasReceiveAntenna) == "function" and type(attached.hasTransmitAntenna) == "function" then
            local roleOk, canReceive = pcall(attached.hasReceiveAntenna)
            local roleOk2, canTransmit = pcall(attached.hasTransmitAntenna)
            if roleOk and canReceive == true and roleOk2 and canTransmit == true then return true end
        end
    end
    return false
end

local function getRadios()
  ---@type radiointerface[]
  local radios = {}
    for _, hub in ipairs(hubList) do
        for pin = 3, 6 do
            if hasDuplexRadio(peripheralLocation(hub.id, pin)) then
---@diagnostic disable-next-line: missing-fields
                radios["radio" .. hub.id .. "_" .. pin] = {
                    enabled = true,
                    hub = hub.id,
                    pin = pin,
                    channel = 433,
                    rf = 32,
                    hairpin = false,
                }
            end
        end
    end
    for _, pin in ipairs(localPins) do
        if hasDuplexRadio(pin) then
---@diagnostic disable-next-line: missing-fields
            radios["radio_local_" .. pin] = {
                enabled = true,
                pin = pin,
                channel = 433,
                rf = 32,
                hairpin = false,
            }
        end
    end

    return radios
end

local function getModems()
    ---@type table<string, table>
    local modems = {}
    for _, hub in ipairs(hubList) do
        for pin = 3, 6 do
            local location = peripheralLocation(hub.id, pin)
            local ok, attached = pcall(cee.getPeripheral, location)
            if ok and iface.isComputerCraftModem(attached) then
                local name = "modem" .. hub.id .. "_" .. pin
                modems[name] = {
                    enabled = true,
                    hub = hub.id,
                    pin = pin,
                    channel = 4242,
                    replyChannel = 4242,
                    hairpin = false,
                }
            end
        end
    end
    for _, pin in ipairs(localPins) do
        local ok, attached = pcall(cee.getPeripheral, pin)
        if ok and iface.isComputerCraftModem(attached) then
            modems["modem_local_" .. pin] = {
                enabled = true,
                pin = pin,
                channel = 4242,
                replyChannel = 4242,
                hairpin = false,
            }
        end
    end
    return modems
end

local firstPort = defaultWired[1] and defaultWired[1].name or "local_pin1"
local secondPort = defaultWired[2] and defaultWired[2].name or "local_pin2"
local upstreamPort = defaultWired[3] and defaultWired[3].name or "local_pin3"

local cfg, existed = config.load(CONFIG_PATH, {
    ip = "192.168.1.1",
    hostname = "Router",
    radios = getRadios(),
    modems = getModems(),
    ingress = { default = "loose", interfaces = {
        [firstPort] = "strict",
        [secondPort] = "strict",
    } },
    arp_timeout = 60000,
    max_unique_connections = 32,
    -- Seconds between statistics lines (per interface: packets in/out, drops, busiest second).
    -- 0 = off. Diagnostics.
    stats_interval = 0,
    log_events = false, -- log every event received by the stack (very verbose)
    firewall = { enabled = false, routes = {} },
    dhcp = {
        enabled = true,
        scopes = {
            {
                interfaces = { firstPort },
                pool = "routes",
                gateway = "192.168.1.1",
                dns = "192.168.1.1",
                lease_time = 3600,
                ttl = 64,
            },
            {
                interfaces = { secondPort },
                pool = "routes",
                gateway = "192.168.2.1",
                dns = "192.168.2.1",
                lease_time = 3600,
                ttl = 64,
            },
        },
    },
    -- Names (net/dns.lua). Local records take priority; misses can be forwarded in order.
    -- DHCP clients use the router as their DNS server.
    dns = { enabled = true, ttl = 60, records = {}, upstreams = {}, upstream_timeout = 2 },
    wired = defaultWired,
    routes = {
      { cidr = "192.168.1.0/24", iface = firstPort },   -- first LAN / DHCP pool
      { cidr = "192.168.2.0/24", iface = secondPort },  -- second LAN / DHCP pool
      { cidr = "0.0.0.0/0",   iface = upstreamPort },    -- upstream link
    },
    addresses = {
        [firstPort] = "192.168.1.1",
        [secondPort] = "192.168.2.1",
        [upstreamPort] = "0.0.0.0",
    }, -- CHANGE THESE TO MATCH YOUR NETWORKS
    nat = {
        enabled = false,
        lan = { firstPort },
        wan = "pin3",             -- set to the WAN interface name in config JSON
        forwards = {
          { proto = "TCP", public_port = 80,  lan_ip = "192.168.1.2", lan_port = 80  },
        },
        -- public_ip = "...", -- optional; default = WAN interface's address
        timeouts = { udp = 60, tcp = 600, icmp = 10 },
        max_flows = 4096,
    },
})

assert(cfg.dns == nil or type(cfg.dns) == "table", "dns config must be an object")
cfg.dns = cfg.dns or {}
cfg.dns.upstreams = cfg.dns.upstreams or {}
cfg.dns.upstream_timeout = cfg.dns.upstream_timeout or 2

if cfg.strict_ingress ~= nil then
    cfg.ingress.default = cfg.strict_ingress and "strict" or "off"
    cfg.strict_ingress = nil
end
if not existed then print("Generated initial router config from connected hardware.") end
config.save(CONFIG_PATH, cfg)

local MACHINE_IP = cfg.ip
local HOSTNAME = cfg.hostname
assert(cfg.log_events == nil or type(cfg.log_events) == "boolean",
    "log_events must be true or false")

print("Machine IP: " .. MACHINE_IP)
print("Hostname: " .. HOSTNAME)
print("Found " .. #hubList .. " hub(s) and " .. #localPins .. " local pin(s):")
for i, hub in ipairs(hubList) do print("Hub " .. i .. ": " .. hub.id) end
if #hubList == 0 then print("No hubs found; using local pins where available.") end
---@type Stack
local stack
if _G.netStack then
  stack = _G.netStack
else
  stack = Stack.new({
    ip = MACHINE_IP,
    hostname = HOSTNAME,
    forwarding = true,
    ingress = cfg.ingress,
    arpTimeout = cfg.arp_timeout,
    maxNeighbors = cfg.max_unique_connections,
    statsInterval = cfg.stats_interval,
    logEvents = cfg.log_events,
    firewall = cfg.firewall,
    dhcp = cfg.dhcp,
    nat = cfg.nat,
    addresses = cfg.addresses,
    routes = route.fromList(cfg.routes),
    log = cfg.log or false
  })
end
stack.logEvents = cfg.log_events == true
if stack.logEvents then print("Raw event logging enabled (very verbose).") end
for _, w in ipairs(cfg.wired) do
    if w.hub ~= nil then
        stack:addInterface(iface.wired(w.name, w.hub, w.pin, { hairpin = w.hairpin }))
    else
        stack:addInterface(iface.pin(w.name, w.pin, { hairpin = w.hairpin }))
    end
end

local HAS_WIRELESS_CAPABILITY = false
if next(cfg.radios) ~= nil then
  for k, r in pairs(cfg.radios) do
    if r.enabled then
      local location = peripheralLocation(r.hub, r.pin)
      local radioIface = iface.radioFromPeripherals(
---@diagnostic disable-next-line: missing-fields
        k, location, r.channel, r.rf, { hairpin = r.hairpin })
      if radioIface then
        HAS_WIRELESS_CAPABILITY = true
        stack:addInterface(radioIface)
      else
        print("No radio found at " .. locationLabel(r.hub, r.pin) .. ", skipping.")
      end
    end
  end
else
  print("No radios configured, skipping wireless.")
end
local HAS_MODEM_CAPABILITY = false
if next(cfg.modems) ~= nil then
  for k, m in pairs(cfg.modems) do
    if m.enabled then
      local channel = m.channel or 4242
      local location = peripheralLocation(m.hub, m.pin)
      local modemIface = iface.modemFromPeripherals(
        k, location, { channel = channel, replyChannel = m.replyChannel, hairpin = m.hairpin })
      if modemIface then
        HAS_MODEM_CAPABILITY = true
        stack:addInterface(modemIface)
      else
        print("No ComputerCraft modem found at " .. locationLabel(m.hub, m.pin) .. ", skipping.")
      end
    end
  end
else
  print("No ComputerCraft modems configured, skipping.")
end
---@type DnsServer
local dnsServer
if cfg.dns and cfg.dns.enabled then
    dnsServer = require("net.dns").server(stack, {
        records = cfg.dns.records,
        ttl = cfg.dns.ttl,
        upstreams = cfg.dns.upstreams,
        upstream_timeout = cfg.dns.upstream_timeout,
    })
end

-- Warn about routes that point at interfaces that don't exist.
for _, r in ipairs(stack.routes:toList()) do
    if not stack.interfaces[r.iface] then
        print("WARNING: route " .. r.cidr .. " uses unknown interface '" .. r.iface .. "'")
    end
end
if cfg.ip == "0.0.0.0" then
    print("WARNING: router IP is unconfigured; set ip and DHCP gateway before use.")
end
if stack.dhcpServer and #stack.routes.list == 0 then
    print("WARNING: DHCP has no address pool yet; configure routes before serving clients.")
end
if stack.nat then
    if not stack.interfaces[stack.nat.wan] then
        print("WARNING: nat.wan '" .. stack.nat.wan .. "' is not a configured interface")
    end
    for _, name in ipairs(cfg.nat.lan or {}) do
        if not stack.interfaces[name] then
            print("WARNING: nat.lan lists unknown interface '" .. name .. "'")
        end
    end
    print("NAT: LAN -> " .. table.concat(cfg.nat.lan or {}, ",") ..
        " via " .. stack.nat.wan .. " as " .. (cfg.nat.public_ip or cfg.addresses[stack.nat.wan] or "unknown"))
    if next(stack.nat.forwards) then
        local list = {}
        for _, rule in pairs(stack.nat.forwards) do
---@diagnostic disable-next-line: no-unknown
            list[#list + 1] = rule.proto .. " " .. rule.public_port ..
                " -> " .. rule.lan_ip .. ":" .. rule.lan_port
        end
        table.sort(list)
        print("NAT forwards: " .. table.concat(list, ", "))
    end
end
-- Say what is switched on (config.load fills in defaults, so features can turn
-- on without you editing the file).
if stack.dhcpServer then
    if cfg.dhcp.scopes then
        for index, scope in ipairs(cfg.dhcp.scopes) do
            local served = scope.interfaces or {}
            print("DHCP scope " .. index .. ": " .. table.concat(served, ", ")
                .. ", gateway " .. (scope.gateway or cfg.dhcp.gateway or cfg.ip))
            for _, name in ipairs(served) do
                if not stack.interfaces[name] then
                    print("WARNING: DHCP scope " .. index .. " lists unknown interface '" .. name .. "'")
                end
            end
        end
    else
        local served = cfg.dhcp.interfaces
        print("DHCP server: " .. (served and table.concat(served, ", ") or "all interfaces"))
        for _, name in ipairs(served or {}) do
            if not stack.interfaces[name] then
                print("WARNING: dhcp.interfaces lists unknown interface '" .. name .. "'")
            end
        end
    end
end
if dnsServer then
    local count = 0
    for _ in pairs(dnsServer.records) do count = count + 1 end
    print("DNS server: " .. count .. " record(s)")
    if #dnsServer.upstreams > 0 then
        print("DNS upstreams: " .. table.concat(dnsServer.upstreams, ", ")
            .. " (timeout " .. dnsServer.upstreamTimeout .. "s each)")
    end
elseif stack.dhcpServer then
    local usesRouterDns = cfg.dhcp.dns == nil
    if cfg.dhcp.scopes then
        usesRouterDns = false
        for _, scope in ipairs(cfg.dhcp.scopes) do
            if scope.dns == nil and cfg.dhcp.dns == nil then usesRouterDns = true end
        end
    end
    if usesRouterDns then
        print("NOTE: DHCP tells some clients the router is their DNS server, but the DNS server is off.")
    end
end
if stack.firewall then print("Firewall: enabled") end
if HAS_WIRELESS_CAPABILITY then
  for _, r in pairs(cfg.radios) do
    if r.enabled then
      print("Radio: " .. locationLabel(r.hub, r.pin) .. ", channel " .. r.channel .. ", RF " .. r.rf
        .. ", hairpin forwarding " .. (r.hairpin and "allowed (repeater)" or "dropped"))
    end
  end
end
if HAS_MODEM_CAPABILITY then
  for _, m in pairs(cfg.modems) do
    if m.enabled then
      local channel = m.channel or 4242
      print("ComputerCraft modem: " .. locationLabel(m.hub, m.pin) .. ", channel " .. channel
        .. ", reply channel " .. (m.replyChannel or channel))
    end
  end
end
if (cfg.stats_interval or 0) > 0 then
    print("Statistics: a line per interface every " .. cfg.stats_interval .. " s")
end
print("Ingress policy default: " .. stack.ingressDefault)
for name, mode in pairs(stack.ingressInterfaces) do
    print("Ingress policy " .. name .. ": " .. mode)
    if not stack.interfaces[name] then
        print("WARNING: ingress policy lists unknown interface '" .. name .. "'")
    end
end

-- stack.onEvent = function(ev)
--     print("Received event: " .. tostring(ev[1]))
-- end

stack:run()
