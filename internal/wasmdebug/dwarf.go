package wasmdebug

import (
	"debug/dwarf"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
)

// DWARFLines is used to retrieve source code line information from the DWARF data.
type DWARFLines struct {
	// d is created by DWARF custom sections.
	d *dwarf.Data
	// linesPerEntry maps dwarf.Offset for dwarf.Entry to the list of lines contained by the entry.
	// The value is sorted in the increasing order by the address.
	linesPerEntry map[dwarf.Offset][]line
	mux           sync.Mutex
}

type line struct {
	addr uint64
	pos  dwarf.LineReaderPos
}

// NewDWARFLines returns DWARFLines for the given *dwarf.Data.
func NewDWARFLines(d *dwarf.Data) *DWARFLines {
	if d == nil {
		return nil
	}
	return &DWARFLines{d: d, linesPerEntry: map[dwarf.Offset][]line{}}
}

// isTombstoneAddr returns true if the given address is invalid a.k.a tombstone address which was made no longer valid
// by linker. According to the DWARF spec[1], the value is encoded as 0xffffffff for Wasm (as 32-bit target),
// but some tools encode it either in -1, -2 [2] or 1<<32 (This might not be by tools, but by debug/dwarf package's bug).
//
// [1] https://dwarfstd.org/issues/200609.1.html
// [2] https://github.com/WebAssembly/binaryen/blob/97178d08d4a20d2a5e3a6be813fc6a7079ef86e1/src/wasm/wasm-debug.cpp#L651-L660
// [3] https://reviews.llvm.org/D81784
func isTombstoneAddr(addr uint64) bool {
	addr32 := int32(addr)
	return addr32 == -1 || addr32 == -2 ||
		addr32 == 0 // This covers 1 <<32.
}

// Line returns the line information for the given instructionOffset which is an offset in
// the code section of the original Wasm binary. Returns empty string if the info is not found.
func (d *DWARFLines) Line(instructionOffset uint64) (ret []string) {
	if d == nil {
		return
	}

	// DWARFLines is created per Wasm binary, so there's a possibility that multiple instances
	// created from a same binary face runtime error at the same time, and that results in
	// concurrent access to this function.
	d.mux.Lock()
	defer d.mux.Unlock()

	cu, inlinedRoutines := d.findEntries(instructionOffset)

	// If the relevant compilation unit is not found, nothing we can do with this DWARF info.
	if cu == nil {
		return
	}

	lineReader, err := d.d.LineReader(cu)
	if err != nil || lineReader == nil {
		return
	}
	var lines []line
	var ok bool
	var le dwarf.LineEntry
	// Get the lines inside the entry.
	if lines, ok = d.linesPerEntry[cu.Offset]; !ok {
		// If not found, we create the list of lines by reading all the LineEntries in the Entry.
		//
		// Note that the dwarf.LineEntry.SeekPC API shouldn't be used because the Go's dwarf package assumes that
		// all the line entries in an Entry are sorted in increasing order which *might not* be true
		// for some languages. Such order requirement is not a part of DWARF specification,
		// and in fact Zig language tends to emit interleaved line information.
		//
		// Thus, here we read all line entries here, and sort them in the increasing order wrt addresses.
		for {
			pos := lineReader.Tell()
			err = lineReader.Next(&le)
			if errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				return
			}
			// TODO: Maybe we should ignore tombstone addresses by using isTombstoneAddr,
			//  but not sure if that would be an issue in practice.
			lines = append(lines, line{addr: le.Address, pos: pos})
		}
		sort.Slice(lines, func(i, j int) bool { return lines[i].addr < lines[j].addr })
		d.linesPerEntry[cu.Offset] = lines // Caches for the future inquiries for the same Entry.
	}

	// Now we have the lines for this entry. We can find the corresponding source line for instructionOffset
	// via binary search on the list.
	n := len(lines)
	index := sort.Search(n, func(i int) bool { return lines[i].addr >= instructionOffset })

	if index == n { // This case the address is not found. See the doc sort.Search.
		return
	}

	ln := lines[index]
	if ln.addr != instructionOffset {
		// If the address doesn't match exactly, the previous entry is the one that contains the instruction.
		// That can happen anytime as the DWARF spec allows it, and other tools can handle it in this way conventionally
		// https://github.com/gimli-rs/addr2line/blob/3a2dbaf84551a06a429f26e9c96071bb409b371f/src/lib.rs#L236-L242
		// https://github.com/kateinoigakukun/wasminspect/blob/f29f052f1b03104da9f702508ac0c1bbc3530ae4/crates/debugger/src/dwarf/mod.rs#L453-L459
		if index-1 < 0 {
			return
		}
		ln = lines[index-1]
	}

	// Advance the line reader for the found position.
	lineReader.Seek(ln.pos)
	err = lineReader.Next(&le)
	if err != nil {
		// If we reach this block, that means there's a bug in the []line creation logic above.
		panic("BUG: stored dwarf.LineReaderPos is invalid")
	}

	// In the inlined case, the line info is the innermost inlined function call.
	inlined := len(inlinedRoutines) != 0
	prefix := fmt.Sprintf("%#x: ", instructionOffset)
	if le.File == nil {
		// Malformed .debug_line (e.g. set_file past the file table, or file 0
		// in DWARF<5) yields a LineEntry with a nil File. This runs inside the
		// trap formatting path, so a nil dereference would crash the host
		// instead of surfacing the guest trap (C33 in
		// codebase-audit-2026-10-18.md).
		return
	}
	ret = append(ret, formatLine(prefix, le.File.Name, int64(le.Line), int64(le.Column), inlined))

	if inlined {
		prefix = strings.Repeat(" ", len(prefix))
		files := lineReader.Files()
		// inlinedRoutines contain the inlined call information in the reverse order (children is higher than parent),
		// so we traverse the reverse order and emit the inlined calls.
		for i := len(inlinedRoutines) - 1; i >= 0; i-- {
			inlined := inlinedRoutines[i]
			fileIndex, ok := inlined.Val(dwarf.AttrCallFile).(int64)
			if !ok {
				return
			} else if fileIndex >= int64(len(files)) {
				// This in theory shouldn't happen according to the spec, but guard against ill-formed DWARF info.
				return
			}
			fileName := files[fileIndex]
			if fileName == nil {
				// Same as above: guard against ill-formed DWARF info.
				return
			}
			line, _ := inlined.Val(dwarf.AttrCallLine).(int64)
			col, _ := inlined.Val(dwarf.AttrCallColumn).(int64)
			ret = append(ret, formatLine(prefix, fileName.Name, line, col,
				// Last one is the origin of the inlined function calls.
				i != 0))
		}
	}
	return
}

// findEntries returns the compilation unit containing pc and the chain of
// inlined subroutines containing it, outermost first.
//
// It walks the DIE tree and descends only into entries whose PC ranges contain
// pc, skipping the children of those that do not, the same way addr2line
// tools resolve inlined frames. Scanning all the entries of the compilation
// unit flat instead matches entries of unrelated functions whenever their
// ranges are malformed (see containingRangeEnd), and had to drop those ranges
// altogether, losing real inlined frames such as the innermost one of a trap.
//
// Entries without PC ranges (e.g. namespaces enclosing Rust and C++
// subprograms) are transparent containers.
func (d *DWARFLines) findEntries(pc uint64) (cu *dwarf.Entry, inlined []*dwarf.Entry) {
	// level is an open sibling list: end bounds the ranges of its entries, and
	// matched is true when its parent contains pc.
	type level struct {
		end     uint64
		matched bool
	}
	var levels []level

	r := d.d.Reader()
	for {
		ent, err := r.Next()
		if err != nil || ent == nil {
			return
		}
		if ent.Tag == 0 { // End of a sibling list.
			if len(levels) == 0 {
				return // Malformed: more terminators than parents.
			}
			closed := levels[len(levels)-1]
			levels = levels[:len(levels)-1]
			if closed.matched {
				// The subtree of the innermost entry containing pc is done.
				return
			}
			continue
		}

		if len(levels) == 0 { // Top level: only a compilation unit can contain pc.
			end, ok := d.containingRangeEnd(ent, pc, 0)
			if ent.Tag != dwarf.TagCompileUnit || !ok {
				if ent.Children {
					r.SkipChildren()
				}
				continue
			}
			cu = ent
			if !ent.Children {
				return
			}
			levels = append(levels, level{end: end, matched: true})
			continue
		}

		parent := levels[len(levels)-1]
		if ent.Val(dwarf.AttrLowpc) == nil && ent.Val(dwarf.AttrRanges) == nil {
			// No PC ranges: look inside, bounded by the enclosing range.
			if ent.Children {
				levels = append(levels, level{end: parent.end})
			}
			continue
		}

		end, ok := d.containingRangeEnd(ent, pc, parent.end)
		if !ok {
			if ent.Children {
				r.SkipChildren()
			}
			continue
		}
		if ent.Tag == dwarf.TagInlinedSubroutine {
			inlined = append(inlined, ent)
		}
		if ent.Children {
			levels = append(levels, level{end: end, matched: true})
		}
	}
}

// containingRangeEnd returns the end of ent's PC range containing pc, with
// the end clamped to bound when bound is non-zero, as an entry cannot extend
// past the entry it is nested in.
//
// Ranges starting at a tombstone address (including 0) belong to dead code and
// are ignored. LLVM's wasm output also has ranges whose start label resolved
// to 0 while the end is real; their actual start is unknown, so they are
// ignored too rather than risk reporting an inlined frame that is not there.
//
// debug/dwarf computes a length-encoded DW_AT_high_pc as low+length without
// wrapping at the 32-bit wasm address size, so a range whose end label
// resolved to 0 (or below the start) ends at or past 1<<32. As addr2line tools
// (gimli) do, such a range, or one ending at a tombstone address, covers only
// its start address. That is where LLVM emits such ranges for e.g. an inlined
// call that ends the function, like the trap of an inlined runtime.abort.
func (d *DWARFLines) containingRangeEnd(ent *dwarf.Entry, pc, bound uint64) (uint64, bool) {
	ranges, err := d.d.Ranges(ent)
	if err != nil {
		return 0, false
	}
	for _, pcs := range ranges {
		start, end := pcs[0], pcs[1]
		if isTombstoneAddr(start) {
			continue
		}
		if end >= 1<<32 || isTombstoneAddr(end) {
			end = start + 1
		}
		if bound != 0 && end > bound {
			end = bound
		}
		if start <= pc && pc < end {
			return end, true
		}
	}
	return 0, false
}

func formatLine(prefix, fileName string, line, col int64, inlined bool) string {
	builder := strings.Builder{}
	builder.WriteString(prefix)
	builder.WriteString(fileName)

	if line != 0 {
		builder.WriteString(fmt.Sprintf(":%d", line))
		if col != 0 {
			builder.WriteString(fmt.Sprintf(":%d", col))
		}
	}

	if inlined {
		builder.WriteString(" (inlined)")
	}
	return builder.String()
}
