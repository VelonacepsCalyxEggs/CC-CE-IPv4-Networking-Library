-- Stock DNS server: answers lookups from a JSON records file, with a tiny admin prompt.
-- usage: dnsd [records_file]
-- Point DHCP at it (dhcp.dns = this machine's address) and clients find it by themselves.
local host = require("net.host")
local dns = require("net.dns")
local ip = require("net.ip")
local args          = { ... }
local clientAddress = args[1]
local FILE          = args[2] or "dns_records.json"

local stackOptions = { hostname = "DNS" }
if not clientAddress or clientAddress == "dhcp" or clientAddress == "--dhcp" then
    stackOptions.dhcp = true
elseif ip.parse(clientAddress) then
    stackOptions.ip = clientAddress
else
    error("invalid client IP: " .. tostring(clientAddress)
        .. "; usage: dns_server [client_ip|dhcp] [records_file]", 0)
end

local stack = host.new(stackOptions)

local server = dns.server(stack, {
    file = FILE,
    records = { ["router.local"] = "10.1.1.1" }, -- only used the first time (no file yet)
})
local count = 0
for _ in pairs(server.records) do count = count + 1 end
print("DNS server on " .. stack.ip .. ", " .. count .. " record(s) from " .. FILE)
print("commands: add <name> <ip> | remove <name> | list | quit")

host.run(stack, function()
    while true do
        write("dns> ")
        local command, a, b = read():match("^(%S*)%s*(%S*)%s*(%S*)")
        if command == "add" then
            local ok, err = server:add(a, b)
            print(ok and "ok" or ("error: " .. tostring(err)))
        elseif command == "remove" then
            print(server:remove(a) and "ok" or "no such record")
        elseif command == "list" then
            for name, address in pairs(server.records) do print(name .. " = " .. address) end
        elseif command == "quit" then
            return
        elseif command ~= "" then
            print("unknown command")
        end
    end
end)
