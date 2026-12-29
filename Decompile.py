import os
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

KEYWORDS = [
    "ili_ic_init", "ili_core_spi_setup", "ili_wq_esd_spi_check",
    "ilitek_tddi_wq_esd_check", "ili_touch_esd_gesture_iram",
    "ili_spi_recovery", "ilitek_plat_probe", "ilitek_plat_isr"
]

out_dir = "output_code"
if not os.path.exists(out_dir):
    os.makedirs(out_dir)
out_file = os.path.join(out_dir, "kernel_ilitek_cfg.c")

program = getCurrentProgram()
decomp = DecompInterface()
decomp.openProgram(program)
monitor = ConsoleTaskMonitor()

count = 0
with open(out_file, "w") as f:
    f.write("/* Decompiled stock ILITEK config/SPI/ESD/probe functions */\n\n")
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

print("Decompiled ILITEK cfg functions: {}".format(count))
