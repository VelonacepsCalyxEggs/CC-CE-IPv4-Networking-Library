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

local args = { ... }
local installDir = "/"
local namespace = "net"
local directoryProvided = false
local namespaceProvided = false
local patchPath
local index = 1

while index <= #args do
    local option = args[index]
    if option == "--dir" then
        if not args[index + 1] then
            error("Missing directory after --dir.", 0)
        end
        installDir = args[index + 1]
        directoryProvided = true
        index = index + 2
    elseif option == "--namespace" then
        if not args[index + 1] then
            error("Missing namespace after --namespace.", 0)
        end
        namespace = args[index + 1]
        namespaceProvided = true
        index = index + 2
    elseif option == "--patch" then
        if not args[index + 1] then
            error("Missing file path after --patch.", 0)
        end
        patchPath = args[index + 1]
        index = index + 2
    else
        error("Unknown option: " .. tostring(option), 0)
    end
end

if patchPath and directoryProvided then
    error("--dir cannot be used with --patch.", 0)
end

local function isValidNamespace(value)
    if value == "" or value:sub(1, 1) == "." or value:sub(-1) == "." or value:find("%.%.") then
        return false
    end
    for part in value:gmatch("[^.]+") do
        if not part:match("^[%a_][%w_]*$") then
            return false
        end
    end
    return true
end

if patchPath and not isValidNamespace(namespace) then
    error("Invalid module namespace: " .. namespace, 0)
end

local function patchFile(path, namespace)
    local input, readError = fs.open(path, "r")
    if not input then
        error("Unable to read " .. path .. ": " .. tostring(readError), 0)
    end

    local content = input.readAll()
    input.close()
    local patchedContent, replacements = content:gsub("(require%s*%(%s*['\"])net%.", function(prefix)
        return prefix .. namespace .. "."
    end)

    if replacements == 0 then
        return 0
    end

    local output, writeError = fs.open(path, "w")
    if not output then
        error("Unable to write " .. path .. ": " .. tostring(writeError), 0)
    end
    output.write(patchedContent)
    output.close()
    return replacements
end

if patchPath then
    local replacements = patchFile(patchPath, namespace)
    print("Patched " .. patchPath .. " (" .. replacements .. " require" .. (replacements == 1 and "" or "s") .. ").")
    return
end

if not http then
    error("HTTP is unavailable. Enable the HTTP API in the ComputerCraft server config.", 0)
end

local targetDir = fs.combine(installDir, "net")
if targetDir:sub(1, 1) ~= "/" then
    targetDir = "/" .. targetDir
end

if not namespaceProvided then
    namespace = targetDir:gsub("\\", "/"):gsub("^/+", ""):gsub("/+$", ""):gsub("/", ".")
end

if not isValidNamespace(namespace) then
    error("Invalid module namespace: " .. namespace, 0)
end

if fs.exists(targetDir) and not fs.isDir(targetDir) then
    error(targetDir .. " exists but is not a directory.", 0)
end

fs.makeDir(targetDir)

for _, module in ipairs(modules) do
    local url = baseUrl .. module
    local destination = fs.combine(targetDir, module)
    print("Downloading " .. module .. "...")
    if not shell.run("wget", url, destination) then
        error("Download failed for " .. module .. ". Rerun this installer to retry.", 0)
    end
end

for _, module in ipairs(modules) do
    patchFile(fs.combine(targetDir, module), namespace)
end

print("Networking modules installed in " .. targetDir .. " with namespace \"" .. namespace .. "\".")
print("Restart the computer before using require(\"" .. namespace .. ".host\").")
