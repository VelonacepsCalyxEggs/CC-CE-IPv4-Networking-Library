-- ARP table currently works more like a neighbor table, it's not really doing a job it's
-- designed to do IRL, and I am not sure if it should.
-- Tracked by MAC. Once max entries exist, new ones are refused
-- (policy "reject", the default: practically a DoS vector, but trackable)
-- or the oldest entry is replaced (policy "evict").

local neigh = {}
neigh.__index = neigh

function neigh.new(timeout, max, policy)
    return setmetatable({
        entries = {}, count = 0,
        timeout = timeout or 60000, -- ms; 1 minute, maybe should be more, but I feel like it's fine.
        max = max or 32,
        policy = policy or "reject",
    }, neigh)
end

-- Returns true, or false + full if the table refused the entry.
function neigh:learn(mac, ipStr, ifaceName)
    local now = os.epoch("local")
    local e = self.entries[mac]
    if e then
        e.ip, e.iface, e.expires = ipStr, ifaceName, now + self.timeout
        return true
    end

    if self.count >= self.max then
        if self.policy ~= "evict" then return false, "full" end
        local oldestMac, oldest
        for m, en in pairs(self.entries) do
            if not oldest or en.expires < oldest then oldestMac, oldest = m, en.expires end
        end
        self.entries[oldestMac] = nil
        self.count = self.count - 1
    end

    self.entries[mac] = { ip = ipStr, iface = ifaceName, expires = now + self.timeout }
    self.count = self.count + 1
    return true
end

function neigh:get(mac)
    return self.entries[mac]
end

-- Remove expired entries. onExpire(mac, entry) is called for each
function neigh:sweep(onExpire)
    local now = os.epoch("local")
    for mac, entry in pairs(self.entries) do
        if now >= entry.expires then
            self.entries[mac] = nil
            self.count = self.count - 1
            if onExpire then onExpire(mac, entry) end
        end
    end
end

return neigh
