package tui

import "math/rand/v2"

// The animated logo: a slanted band of light over block letters, with dust.

var logo = []string{
	"  ███   ██   ██ ███████  █████  ██   ██  █████  ██   ██  ███████",
	" ██ ██  ██   ██   ███   ██   ██ ███  ██ ██   ██ ███ ███  ██",
	"███████ ██   ██   ███   ██   ██ ██ █ ██ ██   ██ ██ █ ██  █████",
	"██   ██ ██   ██   ███   ██   ██ ██  ███ ██   ██ ██   ██  ██",
	"██   ██  █████    ███    █████  ██   ██  █████  ██   ██  ███████",
}

const (
	logoWidth  = 72
	logoHeight = 7
)

var dust = []rune("⠁⠂⠄⡀⢀⠠⠐⠈")

type star struct {
	x, y, phase int
	char        rune
}

type cell struct {
	x, y  int
	char  rune
	shade int // 0 is darkest
}

func makeStars(count int) []star {
	stars := make([]star, count)
	for i := range stars {
		stars[i] = star{
			x:     rand.IntN(logoWidth),
			y:     rand.IntN(logoHeight),
			char:  dust[rand.IntN(len(dust))],
			phase: rand.IntN(8),
		}
	}
	return stars
}

// cells is one frame of the animation.
func cells(step int, stars []star) []cell {
	var out []cell
	for _, s := range stars {
		if level := (step/3 + s.phase) % 8; level < 5 {
			out = append(out, cell{s.x, s.y, s.char, level % 3})
		}
	}
	sweep := step % (logoWidth + 30)
	for row, line := range logo {
		for col, c := range []rune(line) {
			if c == ' ' {
				continue
			}
			x, y := col+4, row+1
			distance := x + y*2 - sweep
			shade := 3
			switch d := max(distance, -distance); {
			case d <= 1:
				shade = 6
			case d <= 3:
				shade = 5
			case d <= 6:
				shade = 4
			}
			out = append(out, cell{x, y, c, shade})
		}
	}
	return out
}
