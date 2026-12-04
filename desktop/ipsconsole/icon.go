package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
)

// shieldICO draws the tray icon — a shield in the state's colour — and wraps
// the PNG in an ICO container, which Windows has accepted since Vista. Drawn
// rather than shipped so the state colours live in code next to the states.
func shieldICO(r, g, b uint8) []byte {
	const n = 32
	img := image.NewNRGBA(image.Rect(0, 0, n, n))
	fill := color.NRGBA{r, g, b, 255}
	for y := 2; y < n-1; y++ {
		half := 12.0
		if y > 14 {
			half = 12.0 * float64(n-1-y) / float64(n-15)
		}
		for x := 0; x < n; x++ {
			if dx := float64(x) - 15.5; dx >= -half && dx <= half {
				img.SetNRGBA(x, y, fill)
			}
		}
	}
	white := color.NRGBA{255, 255, 255, 255}
	for i := 0; i < 6; i++ { // check mark
		img.SetNRGBA(10+i, 14+i, white)
		img.SetNRGBA(10+i, 15+i, white)
		img.SetNRGBA(16+i, 19-i*1, white)
		img.SetNRGBA(16+i, 20-i*1, white)
	}

	var pngBuf bytes.Buffer
	_ = png.Encode(&pngBuf, img)

	var ico bytes.Buffer
	binary.Write(&ico, binary.LittleEndian, []uint16{0, 1, 1})
	ico.Write([]byte{n, n, 0, 0})
	binary.Write(&ico, binary.LittleEndian, []uint16{1, 32})
	binary.Write(&ico, binary.LittleEndian, []uint32{uint32(pngBuf.Len()), 22})
	ico.Write(pngBuf.Bytes())
	return ico.Bytes()
}
