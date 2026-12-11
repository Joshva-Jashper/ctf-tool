// Export decompiled functions for CTF inspection. @category CTF
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
public class ExportCTF extends GhidraScript {
    public void run() throws Exception {
        DecompInterface decompiler = new DecompInterface();
        try {
            decompiler.openProgram(currentProgram);
            FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
            int count = 0;
            while (functions.hasNext() && count++ < 150 && !monitor.isCancelled()) {
                Function f = functions.next();
                if (f.isExternal()) continue;
                println("\n// " + f.getName() + " @ " + f.getEntryPoint());
                DecompileResults result = decompiler.decompileFunction(f, 10, monitor);
                if (result.decompileCompleted()) println(result.getDecompiledFunction().getC());
                else println("// Decompilation unavailable: " + result.getErrorMessage());
            }
        } finally { decompiler.dispose(); }
    }
}
