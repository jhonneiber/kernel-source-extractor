import os
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

KEYWORDS = [
    # Carga / cargador IC / USB-PD / JEITA / KPOC
    "rt9471", "mtk_charger", "mtk_switch_charging", "switch_charging",
    "sw_jeita", "do_sw_jeita", "power_path", "select_charging_current",
    "mtk_chg_type", "chg_type_det", "tcpc_rt1711", "rt1711",
    "charger_manager", "mtk_pdc", "mtk_pe", "kpoc",
    "enable_charging", "set_charging_current", "set_input_current",
    "get_battery_temperature", "battery_get_bat_temperature"
]

out_dir = "output_code"
if not os.path.exists(out_dir):
    os.makedirs(out_dir)
out_file = os.path.join(out_dir, "kernel_charger_dump.c")

program = getCurrentProgram()
decomp = DecompInterface()
decomp.openProgram(program)
monitor = ConsoleTaskMonitor()

count = 0
with open(out_file, "w") as f:
    f.write("/* Decompiled stock charging functions for x6831 */\n\n")
    for func in program.getFunctionManager().getFunctions(True):
        name = func.getName()
        low = name.lower()
        if any(k in low for k in KEYWORDS):
            res = decomp.decompileFunction(func, 10, monitor)
            if res and res.decompileCompleted():
                c = res.getDecompiledFunction().getC()
                f.write("// ===== " + name + " @ " + str(func.getEntryPoint()) + " =====\n")
                f.write(c + "\n\n")
                count += 1
            else:
                f.write("// ===== FAILED: " + name + " =====\n\n")

print("Decompiled charger functions: {}".format(count))
