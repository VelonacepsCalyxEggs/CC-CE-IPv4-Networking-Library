---@diagnostic disable: assign-type-mismatch, param-type-mismatch
local iface = require("net.iface")
local route = require("net.route")
local config = require("net.config")
local Stack = require("net.stack")

local CONFIG_PATH = "router_config.json"

local hubList = cee.listHubs()
if #hubList == 0 then error("No hubs found.") end
table.sort(hubList, function(a, b) return tostring(a.id) < tostring(b.id) end)

---@class WiredInterfaceRouterConfigEntry
---@field name string
---@field hub integer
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

local function getRadios()
  ---@type radiointerface[]
  local radios = {}
    for _, hub in ipairs(hubList) do
        for pin = 3, 6 do
            local ok, peripherals = pcall(cee.getPeripherals, { hub.id, pin })
            local hasDuplex = false
            if ok and type(peripherals) == "table" then
                for _, attached in ipairs(peripherals) do
                    if type(attached.hasReceiveAntenna) == "function" and type(attached.hasTransmitAntenna) == "function" then
                        local roleOk, a = pcall(attached.hasReceiveAntenna)
                        local roleOk2, b = pcall(attached.hasTransmitAntenna)
                        if roleOk and a == true and roleOk2 and b == true then hasDuplex = true end
                    end
                end
            end
            if hasDuplex then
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

    return radios
end

local firstPort = defaultWired[1] and defaultWired[1].name or "pin3"

local cfg, existed = config.load(CONFIG_PATH, {
    ip = "0.0.0.0",
    hostname = "Router",
    radios = getRadios(),
    ingress = { default = "loose", interfaces = { [firstPort] = "strict" } },
    arp_timeout = 60000,
    max_unique_connections = 32,
    -- Seconds between statistics lines (per interface: packets in/out, drops, busiest second).
    -- 0 = off. Diagnostics.
    stats_interval = 0,
    firewall = { enabled = false, routes = {} },
    dhcp = {
        enabled = true,
        pool = "routes",
        interfaces = { firstPort },
        lease_time = 3600,
        ttl = 64,
        -- optional: gateway / dns (both default to this router), excluded_ips = { ... }
        -- for static hosts, enforce_ttl = true to clamp the TTL of packets from leased
        -- addresses (clients already apply the lease ttl themselves)
    },
    -- Names (net/dns.lua). DHCP clients use the router as their DNS server, so it answers
    -- for these records: records = { ["alpha.local"] = "10.1.2.10" }. Restart to apply edits.
    dns = { enabled = true, ttl = 60, records = {} },
    wired = defaultWired,
    routes = {
      { cidr = "192.168.1.0/24", iface = "pin3" },       -- LAN subnet (DHCP pool source)
      { cidr = "0.0.0.0/0",   iface = "pin3" },       -- WAN (edit to your WAN iface)
    },
    -- Address per interface. `ip` above is the LAN gateway (what clients are told);
    -- `addresses` adds the WAN address (and any other interface addresses).
    addresses = { ["pin3"] = "0.0.0.0" }, -- CHANGE THIS TO AN ACTUAL ADDRESS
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

if cfg.strict_ingress ~= nil then
    cfg.ingress.default = cfg.strict_ingress and "strict" or "off"
    cfg.strict_ingress = nil
end
if not existed then print("Generated initial router config from connected hardware.") end
config.save(CONFIG_PATH, cfg)

local MACHINE_IP = cfg.ip
local HOSTNAME = cfg.hostname

print("Machine IP: " .. MACHINE_IP)
print("Hostname: " .. HOSTNAME)
print("Found " .. #hubList .. " hub(s):")
for i, hub in ipairs(hubList) do print("Hub " .. i .. ": " .. hub.id) end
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
    firewall = cfg.firewall,
    dhcp = cfg.dhcp,
    nat = cfg.nat,
    addresses = cfg.addresses,
    routes = route.fromList(cfg.routes),
    log = cfg.log or false
  })
end
for _, w in ipairs(cfg.wired) do
    stack:addInterface(iface.wired(w.name, w.hub, w.pin, { hairpin = w.hairpin }))
end

local HAS_WIRELESS_CAPABILITY = false
if next(cfg.radios) ~= nil then
  for k, r in pairs(cfg.radios) do
    if r.enabled then
      local radioIface = iface.radioFromPeripherals(
---@diagnostic disable-next-line: missing-fields
        k, { r.hub, r.pin }, r.channel, r.rf, { hairpin = r.hairpin })
      if radioIface then
        HAS_WIRELESS_CAPABILITY = true
        stack:addInterface(radioIface)
      else
        print("No radio found at hub " .. r.hub .. ", pin " .. r.pin .. ", skipping.")
      end
    end
  end
else
  print("No radios configured, skipping wireless.")
end
---@type DnsServer
local dnsServer
if cfg.dns and cfg.dns.enabled then
    dnsServer = require("net.dns").server(stack, { records = cfg.dns.records, ttl = cfg.dns.ttl })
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
    local served = cfg.dhcp.interfaces
    print("DHCP server: " .. (served and table.concat(served, ", ") or "all interfaces"))
    for _, name in ipairs(served or {}) do
        if not stack.interfaces[name] then
            print("WARNING: dhcp.interfaces lists unknown interface '" .. name .. "'")
        end
    end
end
if dnsServer then
    local count = 0
    for _ in pairs(dnsServer.records) do count = count + 1 end
    print("DNS server: " .. count .. " record(s)")
elseif stack.dhcpServer and not cfg.dhcp.dns then
    print("NOTE: DHCP tells clients the router is their DNS server, but the DNS server is off.")
end
if stack.firewall then print("Firewall: enabled") end
if HAS_WIRELESS_CAPABILITY then
  for _, r in ipairs(cfg.radios) do
    if r.enabled then
      print("Radio: hub " .. r.hub .. ", pin " .. r.pin .. ", channel " .. r.channel .. ", RF " .. r.rf
        .. ", hairpin forwarding " .. (r.hairpin and "allowed (repeater)" or "dropped"))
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
