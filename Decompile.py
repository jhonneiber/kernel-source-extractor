import os
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

KEYWORDS = [
    # Táctil ILITEK / ILI9882
    "ili_sleep", "ili_fw_upgrade", "ili_tddi_init", "ili_tp_reset",
    "ili_reset_ctrl", "ili_ic_func_ctrl", "ili_ic_code_reset",
    "ili_ic_int_trigger", "ili_irq_", "ili_switch_tp_mode",
    "ili_spi_pll_clk_wakeup", "ilitek_tddi_fw_iram",
    # Pantalla ILI7807S / LCM / 90 Hz / bias
    "ili7807", "ili78", "lcm_", "dyn_fps", "dfps",
    "ocp2138", "display_bias", "bdg_lcm"
]

out_dir = "output_code"
if not os.path.exists(out_dir):
    os.makedirs(out_dir)
out_file = os.path.join(out_dir, "kernel_drivers_dump.c")

program = getCurrentProgram()
decomp = DecompInterface()
decomp.openProgram(program)
monitor = ConsoleTaskMonitor()

count = 0
with open(out_file, "w") as f:
    f.write("/* Decompiled stock touch + display/90Hz functions for x6831 */\n\n")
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

print("Decompiled functions: {}".format(count))
