-- Minimal UDP relay for ipchat.lua, run it on a computer clients can reach.
--
-- Usage:
--   ipchat_server [--src <ip|dhcp>] [--dns <server_ip>]
--               [--pin <pin>] [--port <port>]
--
-- Clients must be able to reach this computer on the chosen UDP port. If this
-- server is behind NAT, configure a UDP port forward on its router. Clients
-- behind NAT can still initiate sessions to this server.
--
-- This educational relay has no authentication, encryption, rate limiting, so
-- do not treat this as absoulte best practice, this is supposed to be an example how to use the library, not build an application.

local host = require("net.host")
local ip = require("net.ip")
local net_helpers = require("net.helpers")

local args = { ... }
local valueOptions = {
    { flag = "--src",  name = "src",  type = "string", optional = true, example = "dhcp or 10.1.1.50" },
    { flag = "--dns",  name = "dns",  type = "string", optional = true, example = "10.1.1.1" },
    { flag = "--pin",  name = "pin",  type = "hardpin", optional = true, example = "1" },
    { flag = "--port", name = "port", type = "port", optional = true, example = "5001" },
}

local options = net_helpers.GetOptFromArgsObject(args, valueOptions, "ipchat_server")
local serverAddress = options.src
local dnsServer = options.dns
local pin = options.pin
---@cast pin integer|nil
local port = options.port or 5001
---@cast port port

local stackOptions = { hostname = "ChatServer", pin = pin }
if not serverAddress or serverAddress == "dhcp" then
    stackOptions.dhcp = true
else
    ---@cast serverAddress string
    stackOptions.ip = serverAddress
end
if dnsServer then
    ---@cast dnsServer string
    stackOptions.dns = dnsServer
end

local stack = host.new(stackOptions)
-- Index clients by the source address and port actually observed in each
-- packet, not by a client-supplied name or address. Behind NAT, this is the
-- public endpoint to which replies must be sent.
local clients = {}
local socket
local MAX_CLIENTS = 32
local MAX_NAME_LENGTH = 24
local MAX_MESSAGE_LENGTH = 512
-- The router's default UDP NAT timeout is 60 seconds. Clients send every 20
-- seconds, leaving some room for tick delays; expire peers after 75 seconds.
-- If your network uses a shorter NAT timeout, reduce the keepalive interval.
local CLIENT_TIMEOUT = 75
local CLEANUP_INTERVAL = 10
local KEEPALIVE_INTERVAL = 20

local function clientKey(address, clientPort)
    return address .. ":" .. tostring(clientPort)
end

local function cleanName(value)
    -- Names are shown on a terminal. Strip control characters and cap their
    -- size so a peer cannot inject terminal controls or oversized labels.
    if type(value) ~= "string" then return nil end
    value = value:gsub("[%c]", ""):sub(1, MAX_NAME_LENGTH)
    if value == "" then return "Guest" end
    return value
end

local function sendError(packet, text)
    local ok, err = socket:reply(packet, { kind = "error", text = text })
    if not ok then print("Could not reply to client: " .. tostring(err)) end
end

local function broadcast(message, exceptKey)
    for key, client in pairs(clients) do
        if key ~= exceptKey then
            local ok, err = socket:send(client.address, client.port, message)
            if not ok then
                print("Relay to " .. client.name .. " failed: " .. tostring(err))
            end
        end
    end
end

socket = stack:udp(port, function(packet, transport)
    -- Keep this callback short and non-blocking so the stack can continue
    -- processing other packets. Larger work should be queued to another
    -- coroutine instead of waiting here.
    local message = transport.payload
    if type(message) ~= "table" or type(message.kind) ~= "string" then return end

    local key = clientKey(packet.src, transport.sport)
    local client = clients[key]

    if message.kind == "join" or message.kind == "keepalive" then
        local isNew = client == nil
        if not client then
            local count = 0
            for _ in pairs(clients) do count = count + 1 end
            if count >= MAX_CLIENTS then
                sendError(packet, "chat server is full")
                return
            end
            client = {
                address = packet.src,
                port = transport.sport,
                name = cleanName(message.name) or "Guest",
            }
            clients[key] = client
        elseif message.name ~= nil then
            client.name = cleanName(message.name) or client.name
        end

        client.lastSeen = ip.epochSeconds()
        -- Reply from the service socket's fixed port. This matters for NAT:
        -- the client mapping was opened toward this server address and port.
        local ok, err = socket:reply(packet, { kind = "welcome", name = client.name })
        if not ok then print("Welcome reply failed: " .. tostring(err)) end
        if isNew then
            broadcast({ kind = "notice", text = client.name .. " joined" }, key)
        end
    elseif message.kind == "chat" then
        if not client or type(message.text) ~= "string" then return end
        -- Bound and sanitize untrusted text before relaying it.
        local text = message.text:gsub("[%c]", " "):sub(1, MAX_MESSAGE_LENGTH)
        if text == "" then return end
        client.lastSeen = ip.epochSeconds()
        broadcast({ kind = "chat", name = client.name, text = text })
    elseif message.kind == "leave" and client then
        clients[key] = nil
        broadcast({ kind = "notice", text = client.name .. " left" })
    end
end)

print(("Chat relay listening on %s:%d (max %d clients)"):format(
    stack.ip, port, MAX_CLIENTS))
print("Clients send a keepalive every " .. KEEPALIVE_INTERVAL .. " seconds.")

host.run(stack, function()
    -- UDP has no disconnect event. Expire stale endpoints so departed clients
    -- do not occupy the bounded client table forever.
    while true do
        sleep(CLEANUP_INTERVAL)
        local now = ip.epochSeconds()
        for key, client in pairs(clients) do
            if now - client.lastSeen > CLIENT_TIMEOUT then
                clients[key] = nil
                broadcast({ kind = "notice", text = client.name .. " timed out" })
            end
        end
    end
end)
