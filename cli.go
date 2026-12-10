package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"
)

const progName = "p11tool-new"

// dispatch runs an action. Tests replace it to observe routing without an HSM.
var dispatch = executeAction

// newFlagSet declares all legacy flags (names, defaults and usage text are the legacy contract).
func newFlagSet(o *options, name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.StringVar(&o.lib, "lib", "", "Location of pkcs11 library (default: search common SoftHSM2 paths)")
	fs.StringVar(&o.slot, "slot", "ForFabric", "Slot (token) label")
	fs.StringVar(&o.pin, "pin", "", "Slot PIN (prompted for when empty)")
	fs.StringVar(&o.action, "action", "list", "Action to run: "+actionNames())
	fs.StringVar(&o.keyFile, "keyFile", "/some/dir/key.pem)", "path to key you want to import or getSKI")
	fs.StringVar(&o.keyType, "keyType", "EC", "Type of key (EC,RSA,GENERIC_SECRET,AES,SHA256_HMAC,SHA384_HMAC,DES3; generate also ML-KEM-512|768|1024, ML-DSA-44|65|87)")
	fs.IntVar(&o.keyLen, "keyLen", 32, "Key Length for CKK_GENERIC_SECRET (32,48,...)")
	fs.StringVar(&o.keyLabel, "keyLabel", "tmpkey", "Label of the key / object")
	fs.StringVar(&o.keyStore, "keyStore", "file", "Keystore Type (file,pkcs12)")
	fs.StringVar(&o.keyStorepass, "keyStorepass", "securekey", "Keystore Storepass")
	fs.StringVar(&o.key, "key", "", "Key as HEX String")
	fs.StringVar(&o.csrInfo, "csrInfo", "", "json file with values for CSR Creation")
	fs.StringVar(&o.wrapKey, "wrapKey", "wrapKey", "Label of the wrapping key used for wrap/unwrap")
	fs.StringVar(&o.objClass, "objClass", "", "CKA_CLASS for deletion/wrapping of objects (ALL deletes everything)")
	fs.StringVar(&o.outFile, "outFile", "out.pem", "output file for CSR generation / wrapped keys")
	fs.BoolVar(&o.noDec, "noDec", false, "when set wrapped material will remain encrypted")
	fs.BoolVar(&o.less, "less", true, "Dont show password preamble")
	fs.BoolVar(&o.byCKAID, "byCKAID", false, "when set we will assume keyLabel is a CKA_ID represented as a string")
	fs.StringVar(&o.mechOver, "mechanismOverride", "", "Allow override of mechanism - only supported on certain operations [wrapKeyWithDES3, wrapKeyWithAES]")
	fs.StringVar(&o.inFile, "inFile", "", "file whose bytes are the message to sign/verify (ML-DSA)")
	fs.StringVar(&o.data, "data", "", "message to sign/verify given inline (ML-DSA); mutually exclusive with -inFile")
	fs.StringVar(&o.sigFile, "sigFile", "", "file containing the ML-DSA signature to verify")
	fs.StringVar(&o.ctFile, "ctFile", "", "file containing the ML-KEM ciphertext to decapsulate")
	fs.StringVar(&o.secretFile, "secretFile", "", "destination file (mode 0600) for the ML-KEM shared secret")
	fs.IntVar(&o.maxObjects, "maxObjectsToList", 50, "How many objects to print when listing")
	fs.BoolVar(&o.allowLegacy, "allowLegacy", false, "Acknowledge use of deprecated legacy mechanisms (DES3, SHA-1) and silence the deprecation warning; legacy actions run either way")
	return fs
}

func actionNames() string {
	names := make([]string, len(actionDefs))
	for i, d := range actionDefs {
		names[i] = d.action
	}
	return strings.Join(names, ",")
}

// mappingTable renders the legacy -action to subcommand mapping.
func mappingTable() string {
	var b strings.Builder
	for _, g := range groupTitles {
		fmt.Fprintf(&b, "%s\n", g.title)
		for _, d := range actionDefs {
			if d.group == g.id {
				fmt.Fprintf(&b, "  %-18s  (legacy: -action %s)\n", d.command, d.action)
			}
		}
	}
	return b.String()
}

func legacyUsage(fs *flag.FlagSet, w io.Writer) {
	fmt.Fprintf(w, "Usage: %s -action <action> [flags]   (legacy form)\n       %s <command> [flags]\n\n", progName, progName)
	fmt.Fprintf(w, "Legacy -action values: %s\n\n", actionNames())
	fmt.Fprintf(w, "Flags (single or double dash accepted):\n")
	fs.SetOutput(w)
	fs.PrintDefaults()
	fmt.Fprintf(w, "\nSubcommand equivalents:\n%s\nRun '%s --help' for the grouped command help.\n", mappingTable(), progName)
}

type runError struct{ err error }

func (r runError) Error() string { return r.err.Error() }
func (r runError) Unwrap() error { return r.err }

type usageError struct{ err error }

func (u usageError) Error() string { return u.err.Error() }
func (u usageError) Unwrap() error { return u.err }

// execute runs the CLI and returns the process exit code.
func execute(args []string, stdout, stderr io.Writer) int {
	legacyWarnOut = stderr
	if len(args) == 0 || (strings.HasPrefix(args[0], "-") && !isRootHelp(args[0])) {
		return runLegacy(args, stdout, stderr)
	}
	root := buildRoot(stdout, stderr)
	root.SetArgs(args)
	if err := root.Execute(); err != nil {
		var re runError
		if !errors.As(err, &re) && !errors.As(err, new(usageError)) {
			err = usageError{err}
		}
		return reportError(err, stderr)
	}
	return 0
}

func isRootHelp(a string) bool { return a == "--help" || a == "-h" }

func reportError(err error, stderr io.Writer) int {
	var ue usageError
	if errors.As(err, &ue) {
		fmt.Fprintf(stderr, "Error: %v\nRun '%s --help' for usage.\n", ue.err, progName)
		return 2
	}
	fmt.Fprintf(stderr, "Error: %v\n", err)
	return 1
}

func runLegacy(args []string, stdout, stderr io.Writer) int {
	o := &options{}
	fs := newFlagSet(o, progName)
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			legacyUsage(fs, stdout)
			return 0
		}
		return reportError(usageError{err}, stderr)
	}
	if fs.NArg() > 0 {
		return reportError(usageError{fmt.Errorf("unexpected argument %q", fs.Arg(0))}, stderr)
	}
	def, ok := lookupAction(o.action)
	if !ok {
		// Unknown actions are rejected (previously they silently listed objects).
		return reportError(usageError{fmt.Errorf("unknown -action %q (valid: %s)", o.action, actionNames())}, stderr)
	}
	if err := dispatch(def, o, stdout); err != nil {
		return reportError(err, stderr)
	}
	return 0
}

func executeAction(def *actionDef, o *options, out io.Writer) (err error) {
	if def.legacy != "" {
		warnLegacy(def.legacy, legacyDES3Alter, o.allowLegacy)
	}
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%s failed: internal error: %v", def.action, r)
		}
	}()
	if def.prepare != nil {
		if err = def.prepare(o); err != nil {
			return fmt.Errorf("%s failed: %w", def.action, err)
		}
	}
	if def.needHSM {
		err = withHSM(o, func() error { return def.run(o, out) })
	} else {
		err = def.run(o, out)
	}
	if err != nil {
		return fmt.Errorf("%s failed: %w", def.action, err)
	}
	return nil
}

func buildRoot(stdout, stderr io.Writer) *cobra.Command {
	root := &cobra.Command{
		Use:   progName + " <command> [flags]",
		Short: "PKCS#11 token management tool",
		Long: "PKCS#11 token management tool.\n\n" +
			"The legacy flat-flag form still works: " + progName + " -action <action> [flags].\n" +
			"Legacy -action values: " + actionNames() + "\n\n" +
			"Legacy action to command mapping:\n" + mappingTable() +
			"\nHSM commands share: --lib (default: search SoftHSM2 paths), --slot (default ForFabric),\n" +
			"--pin (default: prompt), --less (default true).",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.SetFlagErrorFunc(func(c *cobra.Command, err error) error { return usageError{err} })
	root.CompletionOptions.DisableDefaultCmd = true
	for _, g := range groupTitles {
		root.AddGroup(&cobra.Group{ID: g.id, Title: g.title})
	}
	for i := range actionDefs {
		root.AddCommand(buildCommand(&actionDefs[i], stdout))
	}
	root.SetHelpCommandGroupID(groupObjects)
	return root
}

func buildCommand(def *actionDef, stdout io.Writer) *cobra.Command {
	o := &options{action: def.action}
	fs := newFlagSet(o, def.command)
	if def.keyType != "" {
		f := fs.Lookup("keyType")
		_ = f.Value.Set(def.keyType)
		f.DefValue = def.keyType
	}
	cmd := &cobra.Command{
		Use:     def.command + " [flags]",
		Short:   def.short,
		Long:    fmt.Sprintf("%s.\n\nEquivalent legacy form: %s -action %s", def.short, progName, def.action),
		GroupID: def.group,
		Args: func(c *cobra.Command, args []string) error {
			if len(args) > 0 {
				return usageError{fmt.Errorf("unexpected argument %q", args[0])}
			}
			return nil
		},
		RunE: func(c *cobra.Command, args []string) error {
			if err := dispatch(def, o, stdout); err != nil {
				return runError{err}
			}
			return nil
		},
	}
	names := def.flags
	if def.legacy != "" {
		names = append(append([]string{}, names...), "allowLegacy")
	}
	if def.needHSM {
		names = append(append([]string{}, connFlags...), names...)
	}
	for _, n := range names {
		cmd.Flags().AddGoFlag(fs.Lookup(n))
	}
	return cmd
}
