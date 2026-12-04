local nmap = require "nmap"
local shortport = require "shortport"
local stdnse = require "stdnse"
local string = require "string"
local table = require "table"

description = [[
Detects a DNP3 outstation and reports its link-layer source address, which is
the outstation's DNP3 address.

The script first reads any frame the outstation sends on connect, since many
outstations send an unsolicited response as soon as a master connects. If
nothing valid arrives, it sweeps a Request Link Status frame across a range of
destination addresses and reads the replies. A valid DNP3 frame begins with the
bytes 0x05 0x64, and the source field of that frame is the outstation's address.

Older DNP3 info scripts use the bin library, which Nmap removed in 7.80, so they
no longer load. This one uses modern Lua and loads on current Nmap.

The sweep range defaults to addresses 0-255 and can be changed:
  --script-args dnp3-info.max=1300
]]

---
-- @usage nmap --script dnp3-info -p 20000 <host>
-- @args dnp3-info.max Highest link address to sweep (default 255).
--
-- @output
-- PORT      STATE SERVICE
-- 20000/tcp open  dnp3
-- | dnp3-info:
-- |   Source Address: 10
-- |   Destination Address: 1
-- |   Direction: outstation to master
-- |_  Link Function: Unconfirmed User Data (4)

author = "tarfouss3"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "intrusive"}

-- Runs on TCP port 20000 or a service named "dnp" by default. For a DNP3
-- outstation on a nonstandard port, point the script at that port with -p and
-- it will still run.
portrule = function(host, port)
  if port.protocol ~= "tcp" or port.state ~= "open" then
    return false
  end
  return true
end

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
  return string.pack("<I2", (~crc) & 0xFFFF)
end

local function link_status_request(dst)
  local header = string.pack("BBBB<I2<I2", 0x05, 0x64, 0x05, 0xC9, dst, 0x0000)
  return header .. dnp3_crc(header)
end

local function find_frame(buf)
  if not buf then return nil end
  local i = buf:find("\x05\x64", 1, true)
  if i and #buf >= i + 9 then
    return buf:sub(i, i + 9)
  end
  return nil
end

action = function(host, port)
  local max = tonumber(stdnse.get_script_args("dnp3-info.max")) or 255

  local sock = nmap.new_socket()
  sock:set_timeout(3000)
  if not sock:connect(host, port) then
    return nil
  end

  local _, response = sock:receive_bytes(10)

  if not find_frame(response) then
    local probe = {}
    for d = 0, max do
      probe[#probe + 1] = link_status_request(d)
    end
    sock:send(table.concat(probe))
    local _, reply = sock:receive_bytes(10)
    response = (response or "") .. (reply or "")
  end
  sock:close()

  local frame = find_frame(response)
  if not frame then
    return nil
  end

  local ctrl = frame:byte(4)
  local dst = string.unpack("<I2", frame, 5)
  local src = string.unpack("<I2", frame, 7)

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
