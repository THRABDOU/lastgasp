//go:build ignore

// Command demogif renders docs/demo.gif from the real output of
// `lastgasp open examples/demo.gasp`.
//
// It is a build-tool, not part of the product: it shells out to the CLI,
// draws the captured stdout with a hand-rolled 5x7 bitmap font and writes an
// animated GIF. Run it from the repository root:
//
//	go run tools/demogif/main.go
//
// The text in the GIF is never invented: every frame is the exact stdout of
// `lastgasp open examples/demo.gasp --color never --packets [--at <t>]`.
package main

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/gif"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	width      = 1280
	marginX    = 16
	titleH     = 38
	footerH    = 26
	lineH      = 19
	glyphScale = 2
	glyphW     = 5
	glyphH     = 7
	advance    = (glyphW + 1) * glyphScale // 12 px between characters
	maxCols    = (width - 2*marginX) / advance
	frameDelay = 40 // centiseconds: 2.5 frames per second
)

// scrubTimes are seconds after the incident start passed to `open --at`.
// The first entry ("") is the full, unscrubbed timeline.
var scrubTimes = []string{"", "0s", "1s", "2s", "2.1s", "3s", "5s", "7s", "10s"}

var palette = color.Palette{
	color.RGBA{0x06, 0x03, 0x0c, 0xff}, // 0 background
	color.RGBA{0x18, 0x0f, 0x26, 0xff}, // 1 title bar
	color.RGBA{0x36, 0x20, 0x44, 0xff}, // 2 rules / borders
	color.RGBA{0xbc, 0xa9, 0xce, 0xff}, // 3 default text
	color.RGBA{0xf1, 0xe9, 0xff, 0xff}, // 4 bright text
	color.RGBA{0xd5, 0x80, 0xff, 0xff}, // 5 section headings
	color.RGBA{0xff, 0x42, 0x6c, 0xff}, // 6 red: broken / failed
	color.RGBA{0x4c, 0xde, 0x9a, 0xff}, // 7 green: ok / up
	color.RGBA{0xe8, 0xbd, 0x65, 0xff}, // 8 amber: marker / scrub moment
	color.RGBA{0x9b, 0x89, 0xaf, 0xff}, // 9 dim: footer / secondary
}

const (
	colBG = iota
	colBar
	colRule
	colText
	colBright
	colHeading
	colRed
	colGreen
	colAmber
	colDim
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "demogif:", err)
		os.Exit(1)
	}
}

func run() error {
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	demo := filepath.Join(root, "examples", "demo.gasp")
	if _, err := os.Stat(demo); err != nil {
		return fmt.Errorf("run from the repository root (examples/demo.gasp: %v)", err)
	}

	// Build the CLI once into a temp directory and capture real output.
	tmp, err := os.MkdirTemp("", "lastgasp-demogif-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	bin := filepath.Join(tmp, "lastgasp")
	if os.PathSeparator == '\\' {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-trimpath", "-o", bin, "./cmd/lastgasp")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		return fmt.Errorf("build lastgasp: %v\n%s", err, out)
	}

	type frameText struct {
		text string
		at   string // the --at argument ("" for the full timeline)
	}
	frames := make([]frameText, 0, len(scrubTimes))
	maxLines := 0
	for _, at := range scrubTimes {
		args := []string{"open", "examples/demo.gasp", "--color", "never", "--packets"}
		if at != "" {
			args = append(args, "--at", at)
		}
		cmd := exec.Command(bin, args...)
		cmd.Dir = root
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("lastgasp %s: %v\n%s", strings.Join(args, " "), err, stderr.String())
		}
		text := strings.ReplaceAll(stdout.String(), "\r\n", "\n")
		if n := len(wrap(text)); n > maxLines {
			maxLines = n
		}
		frames = append(frames, frameText{text: text, at: at})
	}

	// Every frame gets the same bounds (the tallest frame's height) so the
	// GIF can use one global palette and a fixed logical screen.
	height := titleH + 10 + maxLines*lineH + footerH
	images := make([]*image.Paletted, 0, len(frames)*3)
	delays := make([]int, 0, len(frames)*3)
	for _, ft := range frames {
		img, err := render(ft.text, ft.at, atLabel(ft.text), height)
		if err != nil {
			return err
		}
		// Hold each frame for three ticks so the eye can read it.
		for i := 0; i < 3; i++ {
			images = append(images, img)
			delays = append(delays, frameDelay)
		}
	}

	// All frames share the same palette and bounds; a single global color
	// table keeps the file small.
	out := &gif.GIF{
		Image:     images,
		Delay:     delays,
		LoopCount: 0,
		Config:    image.Config{ColorModel: palette, Width: width, Height: height},
		Disposal:  make([]byte, len(images)),
	}
	var buf bytes.Buffer
	if err := gif.EncodeAll(&buf, out); err != nil {
		return fmt.Errorf("encode gif: %v", err)
	}
	dest := filepath.Join(root, "docs", "demo.gif")
	if err := os.WriteFile(dest, buf.Bytes(), 0o644); err != nil {
		return err
	}
	total := time.Duration(len(images)*frameDelay) * time.Second / 100
	fmt.Printf("wrote %s: %d frames, %.1fs, %dx%d, %d bytes\n", dest, len(images), total.Seconds(), width, images[0].Bounds().Dy(), buf.Len())
	return nil
}

// atLabel extracts the RFC 3339 moment from the "At <time>" line the CLI
// prints when scrubbing, so the title bar shows the same instant.
func atLabel(text string) string {
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "At ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "At "))
		}
	}
	return ""
}

// wrap breaks long lines at spaces so every frame fits the fixed width. The
// continuation keeps the original indentation plus two spaces. Wrapping is
// the only transformation applied to the CLI output.
func wrap(text string) []string {
	var out []string
	for _, raw := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		line := strings.TrimRight(raw, " \t")
		for displayWidth(line) > maxCols {
			runes := []rune(line)
			// Find the last space that fits within maxCols runes.
			cut := -1
			for i := maxCols; i > 0 && i < len(runes); i-- {
				if runes[i] == ' ' {
					cut = i
					break
				}
			}
			if cut <= 0 {
				// No space: hard cut.
				out = append(out, string(runes[:maxCols]))
				line = strings.Repeat(" ", indentOf(raw)+2) + string(runes[maxCols:])
				continue
			}
			out = append(out, string(runes[:cut]))
			line = strings.Repeat(" ", indentOf(raw)+2) + strings.TrimLeft(string(runes[cut:]), " ")
		}
		out = append(out, line)
	}
	return out
}

func displayWidth(s string) int {
	// All glyphs in the demo output are single-width; count runes.
	return len([]rune(s))
}

func indentOf(s string) int {
	n := 0
	for _, r := range s {
		if r != ' ' {
			break
		}
		n++
	}
	return n
}

type styledLine struct {
	text  string
	color uint8
}

func classify(lines []string) []styledLine {
	out := make([]styledLine, 0, len(lines))
	for _, l := range lines {
		trim := strings.TrimSpace(l)
		col := uint8(colText)
		body := trim
		switch {
		case l == "":
			out = append(out, styledLine{"", colBG})
			continue
		case strings.HasPrefix(l, "Bundle "):
			col, body = colBright, l
		case trim == "Verdict" || trim == "Timeline" || strings.HasPrefix(trim, "Packets ("):
			col, body = colHeading, l
		case strings.HasPrefix(l, "At "):
			col, body = colAmber, l
		case strings.HasPrefix(trim, ">"), strings.HasPrefix(l, " > "):
			col = colAmber
		case strings.Contains(trim, "probe.fail") || strings.Contains(trim, "failed") ||
			strings.Contains(trim, "broken") || strings.HasSuffix(trim, " down") || strings.Contains(trim, " down "):
			col = colRed
		case strings.Contains(trim, "probe.ok") || strings.Contains(trim, " ok") ||
			strings.Contains(trim, "healthy") || strings.HasSuffix(trim, " up") || strings.Contains(trim, " up "):
			col = colGreen
		case strings.Contains(trim, "unknown"):
			col = colAmber
		case strings.HasPrefix(trim, "status:"), strings.HasPrefix(trim, "confidence:"), strings.HasPrefix(trim, "layer:"):
			col = colBright
		}
		out = append(out, styledLine{body, col})
	}
	return out
}

func render(text, atArg, atISO string, height int) (*image.Paletted, error) {
	lines := classify(wrap(text))
	img := image.NewPaletted(image.Rect(0, 0, width, height), palette)
	// Background and title bar.
	fill(img, 0, 0, width, height, colBG)
	fill(img, 0, 0, width, titleH, colBar)
	fill(img, 0, titleH, width, 1, colRule)

	// Title bar: a small live dot, the command, and the scrub moment.
	fillDisc(img, 18, titleH/2, 5, colAmber)
	drawText(img, marginX+12, 10, "lastgasp open examples/demo.gasp", colBright, glyphScale)
	right := "full timeline"
	if atArg != "" {
		moment := atISO
		if moment == "" {
			moment = atArg
		}
		right = "scrubbed to " + moment
	}
	rw := displayWidth(right) * advance
	drawText(img, width-marginX-rw, 10, right, colAmber, glyphScale)

	// Body.
	y := titleH + 10
	for _, sl := range lines {
		if sl.text != "" {
			drawText(img, marginX, y, sl.text, sl.color, glyphScale)
		}
		y += lineH
	}

	// Footer rule and note.
	fy := height - footerH
	fill(img, 0, fy, width, 1, colRule)
	drawText(img, marginX, fy+7, "one file, no privileges, no network: lastgasp open <bundle.gasp>", colDim, 1)
	return img, nil
}

func fill(img *image.Paletted, x, y, w, h int, c uint8) {
	for yy := y; yy < y+h; yy++ {
		for xx := x; xx < x+w; xx++ {
			if image.Pt(xx, yy).In(img.Bounds()) {
				img.SetColorIndex(xx, yy, c)
			}
		}
	}
}

func fillDisc(img *image.Paletted, cx, cy, r int, c uint8) {
	for dy := -r; dy <= r; dy++ {
		for dx := -r; dx <= r; dx++ {
			if dx*dx+dy*dy <= r*r {
				p := image.Pt(cx+dx, cy+dy)
				if p.In(img.Bounds()) {
					img.SetColorIndex(p.X, p.Y, c)
				}
			}
		}
	}
}

// drawText draws s with the 5x7 font at the given integer scale.
func drawText(img *image.Paletted, x, y int, s string, c uint8, scale int) {
	cx := x
	for _, r := range s {
		g, ok := font[r]
		if !ok {
			g = font['?']
		}
		for row := 0; row < glyphH; row++ {
			bits := g[row]
			for col := 0; col < glyphW; col++ {
				if bits[col] != '#' {
					continue
				}
				for sy := 0; sy < scale; sy++ {
					for sx := 0; sx < scale; sx++ {
						p := image.Pt(cx+col*scale+sx, y+row*scale+sy)
						if p.In(img.Bounds()) {
							img.SetColorIndex(p.X, p.Y, c)
						}
					}
				}
			}
		}
		cx += (glyphW + 1) * scale
	}
}

// font is a hand-rolled 5x7 bitmap font covering printable ASCII. Each glyph
// is seven rows of five columns; '#' is ink and '.' is background.
var font = map[rune][7]string{
	' ':  {".....", ".....", ".....", ".....", ".....", ".....", "....."},
	'!':  {"..#..", "..#..", "..#..", "..#..", "..#..", ".....", "..#.."},
	'"':  {".#.#.", ".#.#.", ".....", ".....", ".....", ".....", "....."},
	'#':  {".#.#.", ".#.#.", "#####", ".#.#.", "#####", ".#.#.", ".#.#."},
	'$':  {"..#..", ".####", "#.#..", ".###.", "..#.#", "####.", "..#.."},
	'%':  {"##..#", "##..#", "...#.", "..#..", ".#...", "#..##", "#..##"},
	'&':  {".##..", "#..#.", "#.#..", ".#...", "#.#.#", "#..#.", ".##.#"},
	'\'': {"..#..", "..#..", ".....", ".....", ".....", ".....", "....."},
	'(':  {"...#.", "..#..", ".#...", ".#...", ".#...", "..#..", "...#."},
	')':  {".#...", "..#..", "...#.", "...#.", "...#.", "..#..", ".#..."},
	'*':  {".....", "..#..", "#.#.#", ".###.", "#.#.#", "..#..", "....."},
	'+':  {".....", "..#..", "..#..", "#####", "..#..", "..#..", "....."},
	',':  {".....", ".....", ".....", ".....", "..#..", "..#..", ".#..."},
	'-':  {".....", ".....", ".....", "#####", ".....", ".....", "....."},
	'.':  {".....", ".....", ".....", ".....", ".....", ".##..", ".##.."},
	'/':  {"....#", "...#.", "...#.", "..#..", ".#...", ".#...", "#...."},

	'0': {".###.", "#...#", "#..##", "#.#.#", "##..#", "#...#", ".###."},
	'1': {"..#..", ".##..", "..#..", "..#..", "..#..", "..#..", ".###."},
	'2': {".###.", "#...#", "....#", "...#.", "..#..", ".#...", "#####"},
	'3': {"#####", "...#.", "..#..", "...#.", "....#", "#...#", ".###."},
	'4': {"...#.", "..##.", ".#.#.", "#..#.", "#####", "...#.", "...#."},
	'5': {"#####", "#....", "####.", "....#", "....#", "#...#", ".###."},
	'6': {"..##.", ".#...", "#....", "####.", "#...#", "#...#", ".###."},
	'7': {"#####", "....#", "...#.", "..#..", ".#...", ".#...", ".#..."},
	'8': {".###.", "#...#", "#...#", ".###.", "#...#", "#...#", ".###."},
	'9': {".###.", "#...#", "#...#", ".####", "....#", "...#.", ".##.."},

	':':  {".....", ".##..", ".##..", ".....", ".##..", ".##..", "....."},
	';':  {".....", ".##..", ".##..", ".....", ".##..", "..#..", ".#..."},
	'<':  {"...#.", "..#..", ".#...", "#....", ".#...", "..#..", "...#."},
	'=':  {".....", ".....", "#####", ".....", "#####", ".....", "....."},
	'>':  {".#...", "..#..", "...#.", "....#", "...#.", "..#..", ".#..."},
	'?':  {".###.", "#...#", "....#", "...#.", "..#..", ".....", "..#.."},
	'@':  {".###.", "#...#", "#.###", "#.#.#", "#.###", "#....", ".###."},
	'[':  {".###.", ".#...", ".#...", ".#...", ".#...", ".#...", ".###."},
	'\\': {"#....", ".#...", ".#...", "..#..", "...#.", "...#.", "....#"},
	']':  {".###.", "...#.", "...#.", "...#.", "...#.", "...#.", ".###."},
	'^':  {"..#..", ".#.#.", "#...#", ".....", ".....", ".....", "....."},
	'_':  {".....", ".....", ".....", ".....", ".....", ".....", "#####"},
	'`':  {".#...", "..#..", ".....", ".....", ".....", ".....", "....."},

	'A': {".###.", "#...#", "#...#", "#####", "#...#", "#...#", "#...#"},
	'B': {"####.", "#...#", "#...#", "####.", "#...#", "#...#", "####."},
	'C': {".###.", "#...#", "#....", "#....", "#....", "#...#", ".###."},
	'D': {"####.", "#...#", "#...#", "#...#", "#...#", "#...#", "####."},
	'E': {"#####", "#....", "#....", "####.", "#....", "#....", "#####"},
	'F': {"#####", "#....", "#....", "####.", "#....", "#....", "#...."},
	'G': {".###.", "#...#", "#....", "#.###", "#...#", "#...#", ".###."},
	'H': {"#...#", "#...#", "#...#", "#####", "#...#", "#...#", "#...#"},
	'I': {".###.", "..#..", "..#..", "..#..", "..#..", "..#..", ".###."},
	'J': {"..###", "...#.", "...#.", "...#.", "...#.", "#..#.", ".##.."},
	'K': {"#...#", "#..#.", "#.#..", "##...", "#.#..", "#..#.", "#...#"},
	'L': {"#....", "#....", "#....", "#....", "#....", "#....", "#####"},
	'M': {"#...#", "##.##", "#.#.#", "#.#.#", "#...#", "#...#", "#...#"},
	'N': {"#...#", "##..#", "#.#.#", "#..##", "#...#", "#...#", "#...#"},
	'O': {".###.", "#...#", "#...#", "#...#", "#...#", "#...#", ".###."},
	'P': {"####.", "#...#", "#...#", "####.", "#....", "#....", "#...."},
	'Q': {".###.", "#...#", "#...#", "#...#", "#.#.#", "#..#.", ".##.#"},
	'R': {"####.", "#...#", "#...#", "####.", "#.#..", "#..#.", "#...#"},
	'S': {".####", "#....", "#....", ".###.", "....#", "....#", "####."},
	'T': {"#####", "..#..", "..#..", "..#..", "..#..", "..#..", "..#.."},
	'U': {"#...#", "#...#", "#...#", "#...#", "#...#", "#...#", ".###."},
	'V': {"#...#", "#...#", "#...#", "#...#", "#...#", ".#.#.", "..#.."},
	'W': {"#...#", "#...#", "#...#", "#.#.#", "#.#.#", "##.##", "#...#"},
	'X': {"#...#", "#...#", ".#.#.", "..#..", ".#.#.", "#...#", "#...#"},
	'Y': {"#...#", "#...#", ".#.#.", "..#..", "..#..", "..#..", "..#.."},
	'Z': {"#####", "....#", "...#.", "..#..", ".#...", "#....", "#####"},

	'a': {".....", ".....", ".###.", "....#", ".####", "#...#", ".####"},
	'b': {"#....", "#....", "####.", "#...#", "#...#", "#...#", "####."},
	'c': {".....", ".....", ".###.", "#....", "#....", "#....", ".###."},
	'd': {"....#", "....#", ".####", "#...#", "#...#", "#...#", ".####"},
	'e': {".....", ".....", ".###.", "#...#", "#####", "#....", ".###."},
	'f': {"..##.", ".#...", "###..", ".#...", ".#...", ".#...", ".#..."},
	'g': {".....", ".####", "#...#", "#...#", ".####", "....#", ".###."},
	'h': {"#....", "#....", "####.", "#...#", "#...#", "#...#", "#...#"},
	'i': {"..#..", ".....", ".##..", "..#..", "..#..", "..#..", ".###."},
	'j': {"...#.", ".....", "..##.", "...#.", "...#.", "#..#.", ".##.."},
	'k': {"#....", "#....", "#..#.", "#.#..", "##...", "#.#..", "#..#."},
	'l': {".##..", "..#..", "..#..", "..#..", "..#..", "..#..", ".###."},
	'm': {".....", ".....", "##.#.", "#.#.#", "#.#.#", "#.#.#", "#...#"},
	'n': {".....", ".....", "####.", "#...#", "#...#", "#...#", "#...#"},
	'o': {".....", ".....", ".###.", "#...#", "#...#", "#...#", ".###."},
	'p': {".....", "####.", "#...#", "#...#", "####.", "#....", "#...."},
	'q': {".....", ".####", "#...#", "#...#", ".####", "....#", "....#"},
	'r': {".....", ".....", "#.##.", "##...", "#....", "#....", "#...."},
	's': {".....", ".....", ".###.", "#....", ".###.", "....#", "####."},
	't': {".#...", ".#...", "###..", ".#...", ".#...", ".#...", "..##."},
	'u': {".....", ".....", "#...#", "#...#", "#...#", "#...#", ".####"},
	'v': {".....", ".....", "#...#", "#...#", "#...#", ".#.#.", "..#.."},
	'w': {".....", ".....", "#...#", "#...#", "#.#.#", "#.#.#", ".#.#."},
	'x': {".....", ".....", "#...#", ".#.#.", "..#..", ".#.#.", "#...#"},
	'y': {".....", "#...#", "#...#", "#...#", ".####", "....#", ".###."},
	'z': {".....", ".....", "#####", "...#.", "..#..", ".#...", "#####"},

	'{': {"...#.", "..#..", "..#..", ".#...", "..#..", "..#..", "...#."},
	'|': {"..#..", "..#..", "..#..", "..#..", "..#..", "..#..", "..#.."},
	'}': {".#...", "..#..", "..#..", "...#.", "..#..", "..#..", ".#..."},
	'~': {".....", ".....", ".#...", "#.#.#", "...#.", ".....", "....."},
}
