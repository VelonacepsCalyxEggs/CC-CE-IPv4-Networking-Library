-- Per route packet filter, applied to FORWARDED traffic only.
--  * A rule set belongs to a route (matched on the packet's DESTINATION), and
--    that route must already exist in the routing table (a /32 route protects
--    a single host).
--  * Traffic addressed to this machine itself (DHCP, local services) is never
--    filtered.
--  * Rules can match the destination port (dport) and/or the source port
--    (sport); the old port key is an alias for dport. A client's request goes
--    to dport = <service>, and the service's reply comes FROM sport = <service>,
--    so replies can be allowed with one rule on the client's route, e.g.
--      { action = "allow", protocol = "udp", sport = 53 }
--    (and "icmp" if ping replies / error messages must pass).
--  * Rules are checked in order, first match wins; no match falls back to the
--    policy ("whitelist" = deny, "blacklist" = allow).
-- TODO
-- Probably remake this to follow more hybrid iptables like rules instead of ufw like rules.
local ip = require("net.ip")
---@alias FirewallAction "allow"|"deny"

---@class FirewallRule
---@field from? string Interface name
---@field to? string
---@field protocol? "TCP"|"UDP"|"ICMP"
---@field action FirewallAction
---@field sport? port
---@field dport? port
---@field port? port
---@field cidr? cidr

---@class CompiledFirewallRule
---@field action FirewallAction
---@field protocol l4protocol|"all"
---@field dport port
---@field sport port

---@class RouteConfig
---@field policy "whitelist"|"blacklist"
---@field rules FirewallRule[]

---@class FirewallConfig
---@field enabled boolean
---@field routes? table<cidr,RouteConfig>

---@class Firewall
---@field policies table<string,RouteConfig>
local firewall = {}
firewall.__index = firewall

local function routeKey(cidr)
    local network, prefix = ip.parseCIDR(cidr)
    if not network then error("Invalid firewall route: " .. tostring(cidr), 3) end
    local size = 2 ^ (32 - prefix)
    network = network - network % size
    return ip.tostring(network) .. "/" .. prefix
end

---@param routes RouteTable
---@param config FirewallConfig
---@return Firewall
function firewall.new(routes, config)
    assert(type(config) == "table", "Firewall configuration must be a table")
    local configuredRoutes = config.routes or {}
    assert(type(configuredRoutes) == "table", "firewall.routes must be a table")
    ---@type table<string, boolean>
    local knownRoutes = {}
    for _, route in ipairs(routes.list) do
        knownRoutes[ip.tostring(route.net) .. "/" .. route.prefix] = true
    end
    ---@type table<string,RouteConfig>
    local policies = {}
    for cidr, routeConfig in pairs(configuredRoutes) do
        local key = routeKey(cidr)
        assert(knownRoutes[key], "Firewall config references unknown route " .. key)
        assert(type(routeConfig) == "table", "Firewall rules for " .. key .. " must be a table")
        assert(routeConfig.policy == "whitelist" or routeConfig.policy == "blacklist",
            "Firewall policy for " .. key .. " must be whitelist or blacklist")
        assert(type(routeConfig.rules or {}) == "table", "Firewall rules for " .. key .. " must be a list")
        ---@type CompiledFirewallRule[]
        local rules = {}
        for index, rule in ipairs(routeConfig.rules or {}) do
            assert(type(rule) == "table", "Firewall rule " .. index .. " for " .. key .. " must be a table")
            assert(rule.action == "allow" or rule.action == "deny",
                "Firewall rule " .. index .. " for " .. key .. " needs action allow or deny")
            local protocol = type(rule.protocol) == "string" and rule.protocol:lower() or "all"
            assert(protocol == "all" or protocol == "tcp" or protocol == "udp" or protocol == "icmp",
                "Firewall rule " .. index .. " for " .. key .. " has an invalid protocol")
            assert(rule.port == nil or rule.dport == nil,
                "Firewall rule " .. index .. " for " .. key .. " sets both port and dport")
            local dport = rule.dport
            if dport == nil then dport = rule.port end
            for name, value in pairs({ dport = dport, sport = rule.sport }) do
                assert(type(value) == "number" and value % 1 == 0 and value >= 0 and value <= 65535,
                    "Firewall rule " .. index .. " for " .. key .. " has an invalid " .. name)
            end
            rules[#rules + 1] = {
                action = rule.action,
                protocol = protocol,
---@diagnostic disable-next-line: assign-type-mismatch
                dport = dport,
                sport = rule.sport,
            }
        end

        policies[key] = { policy = routeConfig.policy, rules = rules }
    end

---@diagnostic disable-next-line: param-type-mismatch
    return setmetatable({ policies = policies }, firewall)
end

---@param packet ippacket
---@param route? Route
---@return boolean
function firewall:allows(packet, route)
    if not route then return true end
    local key = ip.tostring(route.net) .. "/" .. route.prefix
    local policy = self.policies[key]
    if not policy then return true end

    local transport = packet.data
    local protocol = type(transport) == "table" and transport.protocol:lower() or ""
    for _, rule in ipairs(policy.rules) do
        local protocolMatches = rule.protocol == "all" or rule.protocol == protocol
        local dportMatches = rule.dport == nil
            or (transport.dport ~= nil and transport.dport == rule.dport)
        local sportMatches = rule.sport == nil
            or (transport.sport ~= nil and transport.sport == rule.sport)
        if protocolMatches and dportMatches and sportMatches then
            return rule.action == "allow"
        end
    end

    return policy.policy == "blacklist"
end

return firewall
