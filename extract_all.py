# -*- coding: utf-8 -*-
import re
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

PATTERN = re.compile(
    r"(ili_|ilitek_tddi_|ilitek_plat_|"
    r"ddp_dsi_bdg_dynfps|lcm_get_params|lcm_init|lcm_suspend|lcm_resume|"
    r"rt9470|rt9759|tran_chg|tran_charger|battery_get_is_kpoc|rtc_mark_kpoc|"
    r"aw87xxx|aw87_|aw9610x|ocp81375|tran_fp)",
    re.IGNORECASE,
)

import os
if not os.path.isdir("output_code"):
    os.makedirs("output_code")
out_path = "output_code/kernel_all_drivers_dump.c"
decomp = DecompInterface()
decomp.openProgram(currentProgram)
monitor = ConsoleTaskMonitor()
fm = currentProgram.getFunctionManager()

count = 0
with open(out_path, "w") as out:
    out.write("// Volcado completo x6831 stock (Ghidra headless)\n\n")
    for fn in fm.getFunctions(True):
        name = fn.getName()
        if not PATTERN.search(name):
            continue
        res = decomp.decompileFunction(fn, 60, monitor)
        out.write("// === %s @ %s ===\n" % (name, fn.getEntryPoint()))
        if res and res.decompileCompleted() and res.getDecompiledFunction():
            out.write(res.getDecompiledFunction().getC() + "\n\n")
        else:
            out.write("// [DECOMPILE FAILED]\n\n")
        count += 1

print("EXPORT_ALL_OK total_funcs=%d file=%s" % (count, out_path))
