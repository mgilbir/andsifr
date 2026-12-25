package binary

import (
	"bytes"
	"io"

	"github.com/mgilbir/andsifr/internal/wasm"
)

// decodeCustomSection deserializes the data **not** associated with the "name" key in SectionIDCustom.
//
// See https://www.w3.org/TR/2019/REC-wasm-core-1-20191205/#custom-section%E2%91%A0
func decodeCustomSection(r *bytes.Reader, name string, limit uint64) (result *wasm.CustomSection, err error) {
	// limit comes from the declared section size, so bound it by the input before
	// allocating: DWARF is enabled by default, which makes this path the default one.
	if sizeExceeds(r, limit) {
		return nil, errSizeExceeds(r, limit, "custom section "+name)
	}
	buf := make([]byte, limit)
	if _, err = io.ReadFull(r, buf); err != nil {
		return nil, err
	}

	result = &wasm.CustomSection{
		Name: name,
		Data: buf,
	}

	return
}
