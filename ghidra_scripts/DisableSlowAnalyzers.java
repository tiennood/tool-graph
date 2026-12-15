// DisableSlowAnalyzers.java -- Ghidra pre-script.
//
// Decompiler Parameter ID runs the decompiler over EVERY function to infer
// parameter types. On libil2cpp.so (92MB, hundreds of thousands of functions)
// that is 60-80% of a >15 minute analysis, and it changes nothing for name,
// address and callee extraction -- which is all FunctionsDoc needs.
//
// Run with -preScript before auto-analysis so the analyzer never starts.
import ghidra.app.script.GhidraScript;
import ghidra.framework.options.Options;

public class DisableSlowAnalyzers extends GhidraScript {

    private static final String[] EXPENSIVE = {
        "Decompiler Parameter ID",
        "Decompiler Switch Analysis",
        "Stack",
        "Aggressive Instruction Finder",
    };

    @Override
    public void run() throws Exception {
        Options options = currentProgram.getOptions("Analyzers");
        for (String name : EXPENSIVE) {
            try {
                if (options.contains(name)) {
                    options.setBoolean(name, false);
                    println("RG_DISABLED " + name);
                }
            } catch (Exception exc) {
                println("RG_SKIP " + name + ": " + exc.getMessage());
            }
        }
    }
}
