local baseUrl = "https://raw.githubusercontent.com/VelonacepsCalyxEggs/CC-CE-IPv4-Networking-Library/master/data/computercraft/lua/rom/modules/main/net/"
local modules = {
    "config.lua",
    "dhcp.lua",
    "dns.lua",
    "firewall.lua",
    "helpers.lua",
    "host.lua",
    "iface.lua",
    "ip.lua",
    "nat.lua",
    "neigh.lua",
    "route.lua",
    "stack.lua",
    "tcp.lua",
}

if not http then
    error("HTTP is unavailable. Enable the HTTP API in the ComputerCraft server config.", 0)
end

if fs.exists("/net") and not fs.isDir("/net") then
    error("/net exists but is not a directory.", 0)
end

fs.makeDir("/net")

for _, module in ipairs(modules) do
    local url = baseUrl .. module
    local destination = fs.combine("/net", module)
    print("Downloading " .. module .. "...")
    if not shell.run("wget", url, destination) then
        error("Download failed for " .. module .. ". Rerun this installer to retry.", 0)
    end
end

print("Networking modules installed in /net.")
print("Restart the computer before using require(\"net.host\").")
