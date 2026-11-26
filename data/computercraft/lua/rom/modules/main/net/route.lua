-- Routing table with longest prefix match. Routes point at interface names
-- hey, google longest prefix match! pretty cool stuff.
-- (e.g. "pin3", "radio"), not raw pin numbers.
--   routes:add("10.1.1.0/24", "pin3")   -- Local Subnet (direct attach)
--   routes:add("10.3.0.0/16", "radio")  -- Route B
--   routes:add("0.0.0.0/0",   "pin6")   -- Default gateway (if applicable)

local ipmod = require("net.ip")
---@class Route
---@field net integer Numeric network address (host bits normalised to 0)
---@field prefix integer 0..32
---@field iface string Interface name (matches `netinterface.name`)
---@field metric integer Lower wins on equal prefix length

---@class RouteSpec Serialized form (from JSON, from toList)
---@field cidr cidr
---@field iface string
---@field metric? integer

---@class RouteTable
---@field list Route[]
---@field version integer Bumped by add/remove; caches (dhcp) key off it
local route = {}
route.__index = route
---@return RouteTable
function route.new()
    -- version changes whenever a route is added/removed (caches key off it)
---@diagnostic disable-next-line: param-type-mismatch
    return setmetatable({ list = {}, version = 0 }, route)
end

-- Add (or replace) a route. Lower metric wins on equal prefix length.
---@param cidr cidr
---@param ifaceName string
---@param metric? integer
---@return boolean, string?
function route:add(cidr, ifaceName, metric)
    local net, prefix = ipmod.parseCIDR(cidr)
    if not net then return false, "Malformed CIDR: " .. tostring(cidr) end
    net = net - net % (2 ^ (32 - prefix)) -- normalise host bits away
    self:remove(ipmod.tostring(net) .. "/" .. prefix)
    table.insert(self.list, {
        net = net, prefix = prefix, iface = ifaceName, metric = metric or 0,
    })
    self.version = (self.version or 0) + 1
    return true
end

---@param cidr cidr
---@return boolean
function route:remove(cidr)
    local net, prefix = ipmod.parseCIDR(cidr)
    if not net then return false end
    net = net - net % (2 ^ (32 - prefix))
    for i, r in ipairs(self.list) do
        if r.net == net and r.prefix == prefix then
            table.remove(self.list, i)
            self.version = (self.version or 0) + 1
            return true
        end
    end
    return false
end

-- Longest-prefix match. Returns interface name (or nil), and the route entry.
---@param addrStr ipaddress
---@return string?, Route? interface name and the matched route (nil, nil on miss)
function route:lookup(addrStr)
    local addr = ipmod.parse(addrStr)
    if not addr then return nil end
    --- @type table
    local best
    for _, r in ipairs(self.list) do
        if ipmod.inSubnet(addr, r.net, r.prefix) then
            if not best or r.prefix > best.prefix
                or (r.prefix == best.prefix and r.metric < best.metric) then
                best = r
            end
        end
    end
    if best then return best.iface, best end
    return nil
end

-- For saving to JSON: { {cidr=..., iface=..., metric=...}, ... }
---@return RouteSpec[]
function route:toList()
    ---@type RouteSpec[]
    local out = {}
    for _, r in ipairs(self.list) do
        out[#out + 1] = {
            cidr = ipmod.tostring(r.net) .. "/" .. r.prefix,
            iface = r.iface, metric = r.metric,
        }
    end
    return out
end

---@param list RouteSpec[]?
---@return RouteTable
function route.fromList(list)
    local rt = route.new()
    for _, r in ipairs(list or {}) do
        local ok, err = rt:add(r.cidr, r.iface, r.metric)
        if not ok then print("Skipping route: " .. err) end
    end
    return rt
end

return route
