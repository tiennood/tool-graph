// DumpFunctions.java -- Ghidra headless post-script, no Python/Jython dependency.
// Ghidra compiles .java scripts on the fly, so this works on any install.
// Writes canonical JSON (functions sorted by entry, callees sorted+deduped) to
// the path in RG_GHIDRA_OUT, which is exactly the determinism lesson from the
// Androguard bug: sort at the producer, not at the consumer.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;

import java.io.FileWriter;
import java.io.Writer;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public class DumpFunctions extends GhidraScript {

    @Override
    public void run() throws Exception {
        String out = System.getenv("RG_GHIDRA_OUT");
        if (out == null || out.isEmpty()) {
            println("RG_ERROR missing RG_GHIDRA_OUT");
            return;
        }

        List<Function> functions = new ArrayList<>();
        FunctionManager manager = currentProgram.getFunctionManager();
        for (Function function : manager.getFunctions(true)) {
            functions.add(function);
        }
        functions.sort((a, b) -> Long.compare(a.getEntryPoint().getOffset(),
                                                b.getEntryPoint().getOffset()));

        StringBuilder json = new StringBuilder("{\"functions\":[");
        boolean first = true;
        for (Function function : functions) {
            Set<String> callees = new LinkedHashSet<>();
            for (Function callee : function.getCalledFunctions(monitor)) {
                callees.add(callee.getName());
            }
            List<String> sortedCallees = new ArrayList<>(callees);
            Collections.sort(sortedCallees);

            if (!first) {
                json.append(',');
            }
            first = false;
            json.append("{\"name\":\"").append(escape(function.getName())).append("\",")
                .append("\"entry\":\"0x").append(Long.toHexString(function.getEntryPoint().getOffset()))
                .append("\",")
                .append("\"size\":").append(function.getBody().getNumAddresses()).append(',')
                .append("\"is_external\":").append(function.isExternal()).append(',')
                .append("\"callees\":[");
            for (int i = 0; i < sortedCallees.size(); i++) {
                if (i > 0) {
                    json.append(',');
                }
                json.append('"').append(escape(sortedCallees.get(i))).append('"');
            }
            json.append("]}");
        }
        json.append("]}");

        try (Writer writer = new FileWriter(out)) {
            writer.write(json.toString());
        }
        println("RG_WROTE " + functions.size() + " functions");
    }

    private static String escape(String value) {
        return value.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
