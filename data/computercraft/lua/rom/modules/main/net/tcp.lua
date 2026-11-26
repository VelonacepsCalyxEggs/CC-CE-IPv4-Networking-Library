-- Minimal reliable delivery on top of the stack's TCP packet type:
-- stop-and-wait, one outstanding DATA packet per send, ACK per packet_id,
-- retries, dedupe. There is no connection setup. A socket owns a port: packets
-- are sent FROM it, ACKs and replies come back TO it.
--
--   -- server: a socket on a well-known port; answer on the sender's own port
--   local svc
--   svc = tcp.socket(stack, 80, function(src, payload, id, sport)
--       queue[#queue + 1] = { to = src, port = sport, msg = ... }   -- (see below)
--   end)
--   svc:send(job.to, job.port, reply)
--
--   -- client: an ephemeral socket (no port given); replies arrive in onData
--   local sock = tcp.socket(stack, nil, function(src, payload) ... end)
--   local ok, info = sock:send("10.2.2.5", 80, request)      -- blocking
--
--   -- one-shot (nothing comes back to it): temporary ephemeral socket
--   local ok, info = tcp.send(stack, "10.2.2.5", 80, payload)
--
-- IMPORTANT: send blocks until ACKed, so call it from your own coroutine
-- (e.g. inside parallel.waitForAny), never from inside a bind handler or onData.
-- While it waits, that coroutine discards every other event it is handed, so
-- hand work to it through a table queue (events are only good as wake-ups).
---@class TcpPacketOpts
---@field retries? integer
---@field timeout? integer

---@class Tcp
local tcp = {}

local nextId = math.random(1, 1000000)

---@class TcpSocket
---@field stack Stack
---@field port integer
---@field onData fun(src: ipaddress, p: payload, pid: integer, sport: port)
---@field seen table<string,boolean>
---@field seenCount integer
local Socket = {}
Socket.__index = Socket

-- Open a reliable socket. port = nil picks a free ephemeral port.
-- onData(src, payload, packetId, sport) runs once per unique DATA packet;
-- sport is the sender's port, i.e. where a reply should go.
---@param stack Stack
---@param port? port
---@param onData? fun(pck: ippacket, t: tcptransport, s: Stack)
function tcp.socket(stack, port, onData)
    port = port or stack:allocPort()
    --- @type TcpSocket
    local sock = setmetatable({
        stack = stack, port = port, onData = onData, seen = {}, seenCount = 0,
---@diagnostic disable-next-line: param-type-mismatch
    }, Socket)

    stack:bindTCP(port, function(pck, t, s)
        if t.packet_type == "DATA" then
            -- always ACK, even duplicates (the first ACK may have been lost)
            s:sendTCP(pck.src, t.sport, "ACK", t.packet_id, {}, port)
            local key = pck.src .. ":" .. t.sport .. ":" .. t.packet_id
            if not sock.seen[key] then
                if sock.seenCount >= 64 then sock.seen, sock.seenCount = {}, 0 end
                sock.seen[key] = true
                sock.seenCount = sock.seenCount + 1
                if sock.onData then sock.onData(pck.src, t.payload, t.packet_id, t.sport) end
            end
        else -- "ACK"
            os.queueEvent("tcp_ack", port, pck.src, t.sport, t.packet_id)
        end
    end)
    return sock
end

-- Send payload reliably from this socket. Returns true, attempts  or  false, reason.
-- opts: retries (default 3), timeout seconds per attempt (default 2)
---@param dest ipaddress
---@param dport port
---@param payload payload
---@param opts? TcpPacketOpts
---@return boolean
---@return "timeout"|integer|string?
function Socket:send(dest, dport, payload, opts)
    opts = opts or {}
    local retries = opts.retries or 3
    local timeout = opts.timeout or 2
    nextId = nextId + 1
    local id = nextId

    for attempt = 1, retries do
        local ok, err = self.stack:sendTCP(dest, dport, "DATA", id, payload, self.port)
        if not ok then return false, err end

        local timer = os.startTimer(timeout)
        while true do
            local ev, a, b, c, d = os.pullEvent()
            if ev == "tcp_ack" and a == self.port and b == dest and c == dport and d == id then
                os.cancelTimer(timer)
                return true, attempt
            elseif ev == "timer" and a == timer then
                break -- retry
            end
        end
    end
    return false, "timeout"
end

function Socket:close()
    self.stack:unbindTCP(self.port)
end

-- Bind port as a receiving socket (same as tcp.socket(stack, port, onData)).
---@param stack Stack
---@param port port
---@param onData fun(pck: ippacket, t: tcptransport, s: Stack)
---@return TcpSocket
function tcp.attach(stack, port, onData)
    return tcp.socket(stack, port, onData)
end

-- One-shot reliable send from a temporary ephemeral port.
---@param stack Stack
---@param dest ipaddress
---@param dport port
---@param payload payload
---@param opts TcpPacketOpts
---@return boolean
---@return integer|"timeout"|string?
function tcp.send(stack, dest, dport, payload, opts)
    local sock = tcp.socket(stack)
    local ok, info = sock:send(dest, dport, payload, opts)
    sock:close()
    return ok, info
end

return tcp
