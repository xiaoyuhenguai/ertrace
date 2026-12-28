package collect

// Signature results shared by the Windows collectors and the rule engine.
const (
	SigOK        = "ok"      // valid signature, trusted chain
	SigCatalog   = "catalog" // trusted through a Windows catalog
	SigUnsigned  = "unsigned"
	SigUntrusted = "untrusted"
	SigModified  = "modified"
	SigUnknown   = "unknown"
)
