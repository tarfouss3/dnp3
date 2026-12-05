import argparse
import random
import threading
import time

import opendnp3 as o

LATCH = (o.OperationType.LATCH_ON, o.OperationType.LATCH_OFF)
ANALOG_OUTPUTS = (o.AnalogOutputInt16, o.AnalogOutputInt32, o.AnalogOutputFloat32, o.AnalogOutputDouble64)
state = {"pump": True, "valve": False, "setpoints": [1450.0, 50.0], "starts": 0}
lock = threading.Lock()
verbose = False


def describe(command):
    if isinstance(command, o.ControlRelayOutputBlock):
        return f"CROB {command.opType}".replace("OperationType.", "")
    return f"{type(command).__name__} value {command.value!r}"


class Commands(o.ICommandHandler):
    def __init__(self):
        super().__init__()

    def Begin(self):
        pass

    def End(self):
        pass

    def check(self, command, index):
        if isinstance(command, o.ControlRelayOutputBlock):
            ok = index in (0, 1) and command.opType in LATCH
        elif isinstance(command, ANALOG_OUTPUTS):
            ok = index in (0, 1)
        else:
            ok = False
        return o.CommandStatus.SUCCESS if ok else o.CommandStatus.NOT_SUPPORTED

    def Select(self, command, index):
        status = self.check(command, index)
        if verbose:
            print(f"select index {index}: {describe(command)} -> {status}".replace("CommandStatus.", ""), flush=True)
        return status

    def Operate(self, command, index, handler, op_type):
        status = self.check(command, index)
        if verbose:
            print(f"operate index {index}: {describe(command)} -> {status}".replace("CommandStatus.", ""), flush=True)
        if status != o.CommandStatus.SUCCESS:
            return status
        with lock:
            if isinstance(command, o.ControlRelayOutputBlock):
                on = command.opType == o.OperationType.LATCH_ON
                if index == 0:
                    if on and not state["pump"]:
                        state["starts"] += 1
                    state["pump"] = on
                else:
                    state["valve"] = on
            else:
                state["setpoints"][index] = float(command.value)
        return status


class Application(o.IOutstationApplication):
    def __init__(self):
        super().__init__()

    def SupportsWriteAbsoluteTime(self):
        return False

    def WriteAbsoluteTime(self, timestamp):
        return False

    def SupportsAssignClass(self):
        return False

    def GetApplicationIIN(self):
        return o.ApplicationIIN()

    def ColdRestartSupport(self):
        return o.RestartMode.UNSUPPORTED

    def WarmRestartSupport(self):
        return o.RestartMode.UNSUPPORTED

    def ColdRestart(self):
        return 0

    def WarmRestart(self):
        return 0

    def Now(self):
        return o.DNPTime(int(time.time() * 1000))


def main():
    parser = argparse.ArgumentParser(description="Test DNP3 outstation for dnp3-master")
    parser.add_argument("--port", type=int, default=20000)
    parser.add_argument("--address", type=int, default=10)
    parser.add_argument("--master", type=int, default=1)
    parser.add_argument("--no-unsolicited", action="store_true", help="never send unsolicited responses")
    parser.add_argument("--verbose", action="store_true", help="print every command the outstation receives")
    args = parser.parse_args()
    global verbose
    verbose = args.verbose

    manager = o.DNP3Manager(1)
    channel = manager.AddTCPServer(
        "tcp", o.levels.NOTHING, o.ServerAcceptMode.CloseExisting, o.IPEndpoint("0.0.0.0", args.port), None
    )
    config = o.OutstationStackConfig(o.DatabaseConfig(3))
    for kind in ["time_and_interval", "octet_string", "double_binary", "frozen_counter"]:
        setattr(config.database, kind, {})
    config.outstation.params.allowUnsolicited = not args.no_unsolicited
    config.outstation.params.respondToAnyMaster = True
    config.outstation.eventBufferConfig = o.EventBufferConfig.AllTypes(200)
    config.link.LocalAddr = args.address
    config.link.RemoteAddr = args.master
    outstation = channel.AddOutstation("test", Commands(), Application(), config)
    outstation.Enable()
    print(f"outstation {args.address} listening on port {args.port}", flush=True)

    speed = 1450.0
    ticks = 0
    while True:
        with lock:
            pump, valve = state["pump"], state["valve"]
            target, level_setpoint = state["setpoints"]
            starts = state["starts"]
        if pump:
            speed += (target - speed) * 0.3 + random.choice([-1, 1])
        else:
            speed = 0.0
        ticks += 1
        builder = o.UpdateBuilder()
        for index, value in enumerate([25.0, 18.0, round(speed)]):
            builder.Update(o.Analog(float(value), o.Flags(1)), index)
        for index, value in enumerate([pump, valve, False]):
            builder.Update(o.Binary(value, o.Flags(1)), index)
        for index, value in enumerate([pump, valve, False]):
            builder.Update(o.BinaryOutputStatus(value), index)
        for index, value in enumerate([starts, ticks // 10, 0]):
            builder.Update(o.Counter(int(value), o.Flags(1)), index)
        for index, value in enumerate([target, level_setpoint, 0.0]):
            builder.Update(o.AnalogOutputStatus(float(value)), index)
        outstation.Apply(builder.Build())
        time.sleep(1)


if __name__ == "__main__":
    main()
