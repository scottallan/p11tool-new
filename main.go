package main

import (
	"fmt"
	"math"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	pw "github.com/scottallan/p11tool-new/pkcs11wrapper"
	"golang.org/x/term"
)

const (

	// locations to search for pkcs11 lib if none are specified
	defaultLibPaths = `
/usr/lib/softhsm/libsofthsm2.so,
/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so,
/usr/lib/s390x-linux-gnu/softhsm/libsofthsm2.so,
/usr/lib/powerpc64le-linux-gnu/softhsm/libsofthsm2.so,
/usr/local/Cellar/softhsm/2.1.0/lib/softhsm/libsofthsm2.so,
/usr/local/lib/softhsm/libsofthsm2.so`
)

var (
	// shared pkcs11 wrapper struct
	p11w pw.Pkcs11Wrapper
)

type termInfo struct {
	termState *term.State
	curState  *term.State
}

// search comma-separated list of paths for pkcs11 lib
func searchForLib(paths string) (firstFound string, err error) {

	libPaths := strings.Split(paths, ",")
	for _, path := range libPaths {
		if _, err = os.Stat(strings.TrimSpace(path)); !os.IsNotExist(err) {
			firstFound = strings.TrimSpace(path)
			break
		}
	}

	if firstFound == "" {
		err = fmt.Errorf("no suitable paths for pkcs11 library found: %s", paths)
	}

	return
}

func (t *termInfo) askForPin(less bool) (slotPin string, err error) {
	//Start Fun Message for Security.  Note we dont do any of this and simply use terminal package to read in password
	if !less {
		fmt.Printf("***High Security Password Mode Detected***\n\n***Preparing SecureRandom Encrypted Memory Space***\n")
		for i := 1; i <= 10; i++ {
			if math.Mod(float64(i), 2) == 1 {
				fmt.Printf(". %d%%", i*10)
			} else {
				fmt.Print("...")
			}
			time.Sleep(500 * time.Millisecond)
		}
	}
	fmt.Printf("\nEnter Token Password (Pin):")
	bytePassword, err := term.ReadPassword(int(syscall.Stdin))

	if err != nil {
		fmt.Println("Error Getting PIN from Terminal", err)
		return
	}
	slotPin = string(bytePassword)
	bytePassword = []byte{}
	fmt.Println() // it's necessary to add a new line after user's input
	return
}

func (t *termInfo) cleanupPin(slotPin string, p11Pin *string, less bool) {
	if slotPin == "" {
		if !less {
			//Output Fun message for Security.  Note we dont do this scrubbing and simply blank the password before exiting
			fmt.Printf("\n\n*********Srubbing Encrypted Memory Space for Secure Pin*********\n\n*********Writing Random 0's and 1's across 1,000,000 loops to Encrypted Memory Location!!!*********\n\nCLEANING:")
			for i := 1; i <= 10; i++ {
				if math.Mod(float64(i), 2) == 1 {
					fmt.Printf("... %d writes complete...", i*100000)
				} else {
					fmt.Print("...")
				}
				time.Sleep(500 * time.Millisecond)
				if i == 10 {
					fmt.Print("1,000,000 writes complete... EXITING\n\n")
				}
			}
		}
	}
	*p11Pin = ""
}

/*CaseInsensitiveContains Returns true if substr is in string s */
func CaseInsensitiveContains(s, substr string) bool {
	s, substr = strings.ToUpper(s), strings.ToUpper(substr)
	return strings.Contains(s, substr)
}

// withHSM resolves the library and PIN, opens a logged-in session, runs fn and always cleans up.
func withHSM(o *options, fn func() error) error {
	paths := o.lib
	if paths == "" {
		paths = defaultLibPaths
	}
	p11Lib, err := searchForLib(paths)
	if err != nil {
		return err
	}

	termState := termInfo{}
	termState.termState, _ = term.GetState(int(syscall.Stdin))

	p11Pin := o.pin
	if o.pin == "" {
		if p11Pin, err = termState.askForPin(o.less); err != nil {
			return fmt.Errorf("reading PIN: %w", err)
		}
	}

	p11w = pw.Pkcs11Wrapper{
		Library:   pw.Pkcs11Library{Path: p11Lib},
		SlotLabel: o.slot,
		SlotPin:   p11Pin,
	}
	if err = p11w.InitContext(); err != nil {
		return fmt.Errorf("initializing PKCS#11 library %s: %w", p11Lib, err)
	}
	defer p11w.Context.Destroy()
	defer p11w.Context.Finalize()
	if err = p11w.InitSession(); err != nil {
		return fmt.Errorf("opening session on slot %q: %w", o.slot, err)
	}
	defer p11w.Context.CloseSession(p11w.Session)
	if err = p11w.Login(); err != nil {
		return fmt.Errorf("logging in to slot %q: %w", o.slot, err)
	}
	defer p11w.Context.Logout(p11w.Session)
	defer termState.cleanupPin(o.pin, &p11Pin, o.less)

	return fn()
}

func main() {
	gracefulStop := make(chan os.Signal, 2)
	signal.Notify(gracefulStop, syscall.SIGTERM, syscall.SIGINT)
	orig, _ := term.GetState(int(syscall.Stdin))
	go func() {
		sig := <-gracefulStop
		fmt.Fprintf(os.Stderr, "\ncaught signal: %v, exiting\n", sig)
		if orig != nil {
			_ = term.Restore(int(syscall.Stdin), orig)
		}
		os.Exit(130)
	}()

	os.Exit(execute(os.Args[1:], os.Stdout, os.Stderr))
}
