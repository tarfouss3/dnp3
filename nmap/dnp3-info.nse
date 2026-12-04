local nmap = require "nmap"
local shortport = require "shortport"
local stdnse = require "stdnse"
local string = require "string"

description = [[
Detects a DNP3 outstation and reports its link-layer source address.

The script opens a TCP connection and reads the frame the outstation sends.
Many outstations send an unsolicited response as soon as a master connects.
If none arrives, the script sends a Request Link Status frame and reads the
reply. A valid DNP3 frame starts with the bytes 0x05 0x64, and the source
field of that frame is the outstation's DNP3 address.
]]

---
-- @usage nmap --script dnp3-info -p 20000 <host>
--
-- @output
-- PORT      STATE SERVICE
-- 20000/tcp open  dnp3
-- | dnp3-info:
-- |   Source Address: 1207
-- |   Destination Address: 1
-- |_  Function: Unsolicited Response

author = "HTB Academy ICS/OT"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

portrule = shortport.port_or_service(20000, "dnp", "tcp")

local function dnp3_crc(data)
  local crc = 0
  for i = 1, #data do
    crc = crc ~ data:byte(i)
    for _ = 1, 8 do
      if (crc & 1) ~= 0 then
        crc = (crc >> 1) ~ 0xA6BC
      else
        crc = crc >> 1
      end
    end
  end
  crc = (~crc) & 0xFFFF
  return string.pack("<I2", crc)
end

local function link_status_request()
  local header = string.pack("BBBB<I2<I2", 0x05, 0x64, 0x05, 0xC9, 0xFFFF, 0x0000)
  return header .. dnp3_crc(header:sub(1))
end

action = function(host, port)
  local sock = nmap.new_socket()
  sock:set_timeout(3000)

  local ok, err = sock:connect(host, port)
  if not ok then
    stdnse.debug1("connect failed: %s", err)
    return nil
  end

  local status, response = sock:receive_bytes(10)
  if not status or response:sub(1, 2) ~= "\x05\x64" then
    sock:send(link_status_request())
    status, response = sock:receive_bytes(10)
  end
  sock:close()

  if not status or response:sub(1, 2) ~= "\x05\x64" then
    return nil
  end

  local ctrl = response:byte(4)
  local dst = string.unpack("<I2", response, 5)
  local src = string.unpack("<I2", response, 7)

  port.version.name = "dnp3"
  port.version.product = "DNP3 outstation"
  nmap.set_port_version(host, port)

  local prm_funcs = { [0] = "Reset Link", [1] = "Reset User Process",
                      [2] = "Test Link", [3] = "Confirmed User Data",
                      [4] = "Unconfirmed User Data", [9] = "Request Link Status" }
  local sec_funcs = { [0] = "ACK", [1] = "NACK", [11] = "Link Status",
                      [14] = "Not Supported", [15] = "Not Supported" }
  local func = ctrl & 0x0F
  local name
  if (ctrl & 0x40) ~= 0 then
    name = prm_funcs[func] or "Unknown"
  else
    name = sec_funcs[func] or "Unknown"
  end
  local dir = ((ctrl & 0x80) ~= 0) and "master to outstation" or "outstation to master"

  local out = stdnse.output_table()
  out["Source Address"] = src
  out["Destination Address"] = dst
  out["Direction"] = dir
  out["Link Function"] = string.format("%s (%d)", name, func)
  return out
end
