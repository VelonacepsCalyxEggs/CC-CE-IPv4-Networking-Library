---@meta
-- LuaLS type definitions for the CEE network library (net/*.lua).

-- Basic aliases

---@alias ipaddress string Dotted quad, each part 0..255: "10.1.1.5". "0.0.0.0" = not configured yet, "255.255.255.255" = broadcast.
---@alias cidr string Address and prefix length: "10.1.1.0/24".
---@alias macaddress string Six hex pairs: "02:CC:00:00:00:05".
---@alias port integer 0..65535. Services bind a fixed port; clients use a free one from ip.EPHEMERAL_FIRST..ip.EPHEMERAL_LAST. As a source port, 0 = "no reply expected".
---@alias payload string|number|boolean|table What a UDP/TCP packet carries. Its serialised size must not exceed ip.MAX_PAYLOAD_SIZE.
---@alias rawpacket table A packet as received from the hardware, before ip.validate has checked it.
---@alias l4protocol "TCP"|"UDP"|"ICMP"

---@alias icmptype
---| 0 # echo reply
---| 1 # echo request
---| 3 # destination unreachable (no route, or a closed port)
---| 4 # time exceeded (TTL ran out)
---| 5 # neighbor table full

---@class icmptypes
---@field ECHO_REPLY 0
---@field ECHO_REQUEST 1
---@field DEST_UNREACHABLE 3
---@field TIME_EXCEEDED 4
---@field TABLE_FULL 5

-- Layer 3: the IP packet

---@class ippacket
---@field mac? macaddress MAC of the previous hop; every machine stamps its own when it transmits.
---@field src ipaddress
---@field dest ipaddress
---@field protocol "IP"
---@field ttl integer 0..255, decremented by every router that forwards the packet.
---@field data anytransport The layer-4 packet.

-- Layer 4: transports
---@class transport
---@field protocol l4protocol

---@class udptransport: transport
---@field protocol "UDP"
---@field sport port Source port: where the answer goes (0 = no reply expected).
---@field dport port Destination port: which service on the destination machine.
---@field payload payload

---@class tcptransport: transport
---@field protocol "TCP"
---@field packet_type "DATA" | "ACK"
---@field sport port Source port: where the ACK / reply goes.
---@field dport port Destination port.
---@field packet_id number Sender's sequence number; the ACK repeats it.
---@field payload payload

---@class icmptransport: transport
---@field protocol "ICMP"
---@field payload icmppayload

---@alias anytransport udptransport | tcptransport | icmptransport

---@class icmppayload
---@field type icmptype
---@field original_dest? ipaddress Which address the error is about.
---@field packet_id? number Echo id (copied back in replies and in errors about an echo request).
---@field original_protocol? l4protocol Errors only: the kind of packet that failed...
---@field original_sport? port ...its source port (TCP/UDP)...
---@field original_dport? port ...and its destination port (for a closed port, that port).

-- Interfaces (the link layer)

---@alias radiofilter fun(channel: integer, senderId: any, distance: number, margin: number): boolean Return true to keep the message.

---@class netinterface
---@field name string Unique per stack; routes point at it.
---@field type "wired" | "pin" | "radio"
---@field hairpin boolean false = a packet that arrived here is never forwarded back out of it.
---@field send fun(self: netinterface, packet: ippacket): boolean?, string? Returns false + reason on failure; returning nothing counts as success.
---@field receive fun(self: netinterface, ev: table): boolean, rawpacket?, string? matched, packet, and a drop reason such as "filtered" when matched but dropped.

---@class wiredinterface: netinterface
---@field type "wired"
---@field hub integer
---@field pin integer

---@class pininterface: netinterface
---@field type "pin"
---@field pin integer

---@class ifaceoptions
---@field hairpin? boolean Wired/pin: default true. Radio: default false (set true for a repeater).

---@class radiooptions: ifaceoptions
---@field channel? integer
---@field filter? radiofilter

---@class radiointerface: netinterface
---@field type "radio"
---@field radio any
---@field channel? integer
---@field filter? radiofilter

---@class radarifaceFromPeripheralOpts: radiooptions
---@field hairpin? boolean

--- Stack things

---@class IcmpHandler
---@field packet ippacket
---@field transport icmptransport
---@field stack Stack

---@class UdpSocket
---@field stack Stack
---@field port port
---@field handler? function
---@field send fun(self: UdpSocket, destIp: ipaddress, dport: port, payload: payload, ttl?: integer): boolean, string?
---@field reply fun(self: UdpSocket, packet: ippacket, payload: payload, ttl?: integer): boolean, string?
---@field close fun(self: UdpSocket)

--- Utilities

---@meta

---@class net_helpers
net_helpers = {}

---@param args string[]
---@param valueOptions table<string, ValueOption>
---@param programName string
---@param startIndex? integer
---@return table<string, ValidatedValue>
function net_helpers.GetOptFromArgsObject(args, valueOptions, programName, startIndex) end

---@param programName string
---@param valueOptions ValueOption[]
---@return string
function net_helpers.CreateUsageFromValueOptions(programName, valueOptions) end
