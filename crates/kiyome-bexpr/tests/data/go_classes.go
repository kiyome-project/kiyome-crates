// Writes go_classes.bin, what Go says about the classes of the test
// `limited_classes_match_as_in_go`: go run go_classes.go > go_classes.bin
//
// Two bytes for each class, the low one first: a bit for each probe that
// matches, and the top bit if the class compiles. Go 1.26.11 wrote the file.
package main

import (
	"bufio"
	"os"
	"regexp"
)

var parts = []string{"a", "z", "-", "[", "]", "^", "&", `\d`, "+"}

const probes = `&'+,-.5[\]^_abz`

func main() {
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	bodies := []string{""}
	for range 5 {
		var longer []string
		for _, body := range bodies {
			for _, part := range parts {
				longer = append(longer, body+part)
			}
		}
		for _, body := range longer {
			var bits uint16
			if re, err := regexp.Compile("[" + body + "]"); err == nil {
				bits = 1 << 15
				for i := range probes {
					if re.MatchString(probes[i : i+1]) {
						bits |= 1 << i
					}
				}
			}
			out.Write([]byte{byte(bits), byte(bits >> 8)})
		}
		bodies = longer
	}
}
