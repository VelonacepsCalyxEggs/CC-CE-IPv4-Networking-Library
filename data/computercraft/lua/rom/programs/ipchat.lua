-- Small UDP chat client intended as a learning example. It shows the common
-- lifecycle for an application: configure a host, resolve a peer, open a
-- socket, handle packets, and run application work beside the network stack.
-- The same shape can be adapted for status updates, sensor readings, alerts,
-- or simple command/response tools. UDP is not a reliable byte stream, though:
-- messages can be lost, duplicated, or reordered.
--
-- Messages go through ipchat_server.lua rather than directly between clients.
-- This allows clients behind NAT to initiate traffic to one reachable server;
-- it does not make direct client-to-client connections work through NAT.
--
-- Usage:
--   ipchat --server <name|ip> [--name <name>] [--src <ip|dhcp>]
--        [--dns <server_ip>] [--pin <pin>] [--port <port>]
--   Type /quit to leave.
--
-- Example:
--   ipchat --server chat.example.local --name Alice --src dhcp
--   ipchat --server 10.1.1.50 --src 10.1.1.20 --dns 10.1.1.1 --pin 1

local host = require("net.host")
local ip = require("net.ip")
local net_helpers = require("net.helpers")

local args = { ... }
local valueOptions = {
    { flag = "--server", name = "server", type = "string", example = "chat.example.local" },
    { flag = "--name",   name = "name",   type = "string", optional = true, example = "Alice" },
    { flag = "--src",    name = "src",    type = "string", optional = true, example = "dhcp or 10.1.1.20" },
    { flag = "--dns",    name = "dns",    type = "string", optional = true, example = "10.1.1.1" },
    { flag = "--pin",    name = "pin",    type = "hardpin", optional = true, example = "1" },
    { flag = "--port",   name = "port",   type = "port", optional = true, example = "5001" },
}

local options = net_helpers.GetOptFromArgsObject(args, valueOptions, "ipchat")
local serverName = options.server
if type(serverName) ~= "string" or serverName == "" then
    error("--server is required", 0)
end
local clientAddress = options.src
local dnsServer = options.dns
local pin = options.pin
---@cast pin integer|nil
local port = options.port or 5001
---@cast port port

-- Omit --src (or use "dhcp") to ask the local DHCP server for an address.
-- A static address is useful on networks without DHCP, it must belong to the
-- subnet reachable on this computer's selected interface.
local stackOptions = { hostname = "Chat", pin = pin }
if not clientAddress or clientAddress == "dhcp" then
    stackOptions.dhcp = true
else
    ---@cast clientAddress string
    stackOptions.ip = clientAddress
end
if dnsServer then
    -- This setting is used by stack:resolve below. DHCP-provided DNS is used
    -- automatically when --dns is omitted and this host obtained a lease.
    ---@cast dnsServer string
    stackOptions.dns = dnsServer
end

local stack = host.new(stackOptions)
local name = options.name
---@cast name string|nil
if not name or name == "" then
    name = os.getComputerLabel() or ("Guest-" .. tostring(os.getComputerID()))
end
name = name:gsub("[%c]", ""):sub(1, 24)
if name == "" then name = "Guest" end

-- A client socket gets an ephemeral source port. Keeping this socket open lets
-- the server reply to that port, including through a NAT mapping created by
-- the client's first outbound packet.
local socket = stack:udp()
local serverAddress
local connected = false

socket.handler = function(packet, transport)
    -- Only display replies from the configured server endpoint.
    -- IP addresses and UDP packets can be spoofed on an untrusted network.
    if not serverAddress or packet.src ~= serverAddress or transport.sport ~= port then return end
    local message = transport.payload
    if type(message) ~= "table" then return end

    -- Payloads are small tables with a kind discriminator. Real applications
    -- should validate every field and size before using data from the network.
    if message.kind == "welcome" then
        if not connected then
            print("Connected to chat server " .. serverAddress .. " as " .. name)
        end
        connected = true
    elseif message.kind == "chat"
        and type(message.name) == "string" and type(message.text) == "string" then
        print("[" .. message.name .. "] " .. message.text)
    elseif message.kind == "notice" and type(message.text) == "string" then
        print("* " .. message.text)
    elseif message.kind == "error" and type(message.text) == "string" then
        print("Server error: " .. message.text)
    end
end

local function sendToServer(message)
    if not serverAddress then return false, "server address is not resolved" end
    return socket:send(serverAddress, port, message)
end

-- DNS lookup may wait for a reply, so do it in application code, never in the
-- packet handler. host.run keeps stack:run processing packets while read()
-- waits for keyboard input, without it the program would stop receiving.
host.run(stack,
    function()
        local address, resolveError = stack:resolve(serverName)
        if not address then
            print("Cannot resolve chat server " .. serverName .. ": " .. tostring(resolveError))
            return
        end
        serverAddress = address

        local ok, err = sendToServer({ kind = "join", name = name })
        if not ok then
            print("Could not contact chat server: " .. tostring(err))
            return
        end
        -- UDP has no delivery acknowledgement. Retry the join briefly until a
        -- welcome arrives, rather than assuming that a successful send means
        -- the server received it.
        local retryAt = ip.epochSeconds() + 1
        local deadline = ip.epochSeconds() + 5
        while not connected and ip.epochSeconds() < deadline do
            sleep(0.1)
            local now = ip.epochSeconds()
            if not connected and now >= retryAt then
                local retryOk, retryError = sendToServer({ kind = "join", name = name })
                if not retryOk then
                    print("Chat server retry failed: " .. tostring(retryError))
                end
                retryAt = now + 1
            end
        end
        if not connected then
            print("No response from chat server at " .. serverAddress)
            return
        end
        print("Chat ready. Type a message; use /quit to exit.")

        while true do
            write("> ")
            local text = read()
            if text == "/quit" then
                local left, leaveError = sendToServer({ kind = "leave" })
                if not left then print("Could not send leave notice: " .. tostring(leaveError)) end
                sleep(0.1)
                return
            elseif text ~= "" then
                -- A successful send means queued locally, not delivered.
                -- Add message IDs, acknowledgements, and retries if an
                -- application cannot tolerate a lost message.
                local sent, sendError = sendToServer({ kind = "chat", text = text })
                if not sent then print("Message send failed: " .. tostring(sendError)) end
            end
        end
    end,
    function()
        -- The server expires idle clients. Periodic outbound traffic also keeps
        -- ordinary UDP NAT mappings alive, it is not a guarantee for every NAT.
        while true do
            sleep(20)
            if serverAddress then
                local ok, err = sendToServer({ kind = "keepalive", name = name })
                if not ok then print("Keepalive send failed: " .. tostring(err)) end
            end
        end
    end
)
