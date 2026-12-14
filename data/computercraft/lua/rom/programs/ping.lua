-- ICMP example: ping a machine and show round-trip times.
-- usage: ping --dest [name|ip] --src [client_ip|dhcp] --dns [dns_server] --wait [wait_seconds] --count [count]
--   wait_seconds  how long to wait for each reply (default 2)
--   count         number of echo requests to send (default 4)
-- Names are looked up with DNS: with DHCP the lease says which server to ask,
-- with a static client IP pass the DNS server as the third argument.
local host = require("net.host")
local ip = require("net.ip")
local net_helpers = require("net.helpers")
local ICMP = ip.ICMP

local args = { ... }
---@type table<string, ValueOption>
local valueOptions = {
    { flag = "--dest",  name = "dest",  type = "string", example = "example.com" }, -- required
    { flag = "--src",   name = "src",   type = "ip",     optional = true, example = "192.168.1.2" },
    { flag = "--dns",   name = "dns",   type = "ip",     optional = true, example = "8.8.8.8" },
    { flag = "--wait",  name = "wait",  type = "number", optional = true, example = "2" },
    { flag = "--count", name = "count", type = "number", optional = true, example = "4" },
    { flag = "--frequency", name = "frequency", type = "number", optional = true, example = "433" },
}

local options = net_helpers.GetOptFromArgsObject(args, valueOptions, "ping")
local targetName = options.dest
---@cast targetName string
local clientAddress = options.src
---@cast clientAddress ipaddress
local dnsServer = options.dns
---@cast dnsServer ipaddress
local WAIT = options.wait or 2     -- seconds per packet
---@cast WAIT integer
local COUNT = options.count or 4
---@cast COUNT integer
local FREQUENCY = options.frequency or 433
---@cast FREQUENCY integer
if WAIT <= 0 then error("wait must be greater than 0", 0) end
if COUNT < 1 or COUNT % 1 ~= 0 then error("count must be a positive integer", 0) end

local stackOptions = { hostname = "Ping" }
--- @cast stackOptions HostOptions
if not clientAddress or clientAddress == "dhcp" then
    stackOptions.dhcp = { enabled = true }
else
    stackOptions.ip = clientAddress
end
if dnsServer then
    stackOptions.dns = dnsServer
end
if FREQUENCY then
    stackOptions.radio = { channel = FREQUENCY, rf = 32 }
end
local stack = host.new(stackOptions)

local sentAt, gaveUp, received, late = {}, {}, 0, 0

---@cast sentAt table<integer?,number>
---@cast gaveUp table<integer?,number>
-- ICMP replies and errors land here
stack:onICMP(function(pck, t)
    local p = t.payload
    if p.type == ICMP.ECHO_REPLY then
        local rtt = os.epoch("local") - (sentAt[p.packet_id] or gaveUp[p.packet_id] or 0)
        if sentAt[p.packet_id] then
            print(("reply from %s: id=%d time=%d ms"):format(pck.src, p.packet_id, rtt))
            sentAt[p.packet_id] = nil
            received = received + 1
        elseif gaveUp[p.packet_id] then
            print(("late reply from %s: id=%d time=%d ms (exceeded %ds wait)"):format(
                pck.src, p.packet_id, rtt, WAIT))
            gaveUp[p.packet_id] = nil
            late = late + 1
        end
    elseif p.type == ICMP.DEST_UNREACHABLE then
        print("destination unreachable (reported by " .. pck.src .. ")")
    elseif p.type == ICMP.TIME_EXCEEDED then
        print("TTL expired (reported by " .. pck.src .. ")")
    end
end)

host.run(stack, function()
    local target, resolveError = stack:resolve(targetName)
    if not target then
        print("Cannot resolve " .. targetName .. ": " .. tostring(resolveError))
        return
    end
    if target ~= targetName then print("PING " .. targetName .. " (" .. target .. ")") end

    for id = 1, COUNT do
        local ok, err = stack:ping(target, id, 24)
        if ok then
            sentAt[id] = os.epoch("local")
        else
            print("send failed: " .. tostring(err))
        end

        -- wait for THIS packet's reply, yielding so stack:run can deliver it
        local deadline = os.epoch("local") + WAIT * 1000
        while sentAt[id] and os.epoch("local") < deadline do
            sleep(0.1)
        end
        if sentAt[id] then
            gaveUp[id] = sentAt[id]
            sentAt[id] = nil
            print(("no reply for id=%d within %ds"):format(id, WAIT))
        end
    end

    -- one more grace period for late packets
    sleep(WAIT)
    print(("%d sent, %d received, %d late"):format(COUNT, received, late))
end)
