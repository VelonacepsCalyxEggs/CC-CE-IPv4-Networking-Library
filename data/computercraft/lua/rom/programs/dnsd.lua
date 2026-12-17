-- Stock DNS server: answers lookups from a JSON records file, with a tiny admin prompt.
-- usage: dnsd [records_file]
-- Point DHCP at it (dhcp.dns = this machine's address) and clients find it by themselves.
local host = require("net.host")
local dns = require("net.dns")
local net_helpers = require("net.helpers")

local args          = { ... }

local valueOptions = {
    { flag = "--src",      name = "src",      type = "ip",      example = "192.168.1.1",        optional = true },
    { flag = "--file",     name = "file",     type = "string",  example = "/disk/records.json", optional = true }
}

local options = net_helpers.GetOptFromArgsObject(args, valueOptions, "dnsd")
local FILE = options.file or "./records.json"
local stackOptions = { hostname = "DNS", ip = options.src, dhcp = options.src == nil  }

local stack = host.new(stackOptions)

local server = dns.server(stack, {
---@diagnostic disable-next-line: assign-type-mismatch
    file = FILE,
    records = { ["router.local"] = "10.1.1.1" },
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
