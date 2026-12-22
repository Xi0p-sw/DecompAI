// Configure offline analysis of an imported file. Never execute sample code.
// @category DecompAI
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;

public class DecompAIConfigure extends GhidraScript {
    private static final String[] HIGH_ENTROPY_DISABLED = {
        "Decompiler Parameter ID",
        "Decompiler Switch Analysis",
        "Call Convention ID",
        "Function ID",
        "Create Address Tables",
        "x86 Constant Reference Analyzer",
        "Scalar Operand References",
        "Windows x86 PE RTTI Analyzer",
        "Apply Data Archives",
        "ASCII Strings",
        "Embedded Media",
        "WindowsResourceReference",
        "DWARF",
        "Source Language Support",
        "Non-Returning Functions - Discovered",
        "Stack"
    };

    private void disableOpaqueRanges() {
        String spec = System.getenv("DECOMPAI_GHIDRA_OPAQUE_RANGES");
        if (spec == null || spec.isBlank()) return;
        Memory memory = currentProgram.getMemory();
        long imageBase = currentProgram.getImageBase().getOffset();
        var space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        for (String item : spec.split(",")) {
            String[] parts = item.split(":");
            if (parts.length != 2) continue;
            try {
                long rva = Long.parseLong(parts[0]);
                long size = Long.parseLong(parts[1]);
                if (size <= 0) continue;
                Address start = space.getAddress(imageBase + rva);
                Address last = space.getAddress(imageBase + rva + size - 1);
                MemoryBlock block = memory.getBlock(start);
                if (block == null || !block.contains(start)) continue;
                if (!block.getStart().equals(start)) {
                    memory.split(block, start);
                    block = memory.getBlock(start);
                }
                MemoryBlock lastBlock = memory.getBlock(last);
                if (lastBlock == null || !lastBlock.contains(last)) continue;
                if (!lastBlock.getEnd().equals(last)) {
                    memory.split(lastBlock, space.getAddress(imageBase + rva + size));
                }
                block = memory.getBlock(start);
                if (block != null && block.contains(last)) {
                    block.setExecute(false);
                }
            } catch (Exception exc) {
                println("DecompAI: не удалось исключить участок " + item + ": " + exc.getMessage());
            }
        }
    }

    @Override public void run() throws Exception {
        var options = getCurrentAnalysisOptionsAndValues(currentProgram);
        for (var entry : options.entrySet()) {
            if (entry.getKey().toLowerCase(java.util.Locale.ROOT).contains("pdb")
                    && (entry.getValue().equals("true") || entry.getValue().equals("false"))) {
                setAnalysisOption(currentProgram, entry.getKey(), "false");
            }
        }
        if ("high".equals(System.getenv("DECOMPAI_GHIDRA_ENTROPY"))) {
            for (String name : HIGH_ENTROPY_DISABLED) {
                if (!options.containsKey(name)) continue;
                try {
                    setAnalysisOption(currentProgram, name, "false");
                } catch (Exception exc) {
                    println("DecompAI: не удалось отключить анализатор " + name + ": " + exc.getMessage());
                }
            }
            disableOpaqueRanges();
        }
    }
}
