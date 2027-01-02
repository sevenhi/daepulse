package upgrade

// ProdAdmitResult maps internal admission outcome to the panel HTTP contract.
type ProdAdmitResult struct {
	Status         int
	ErrorCode      string
	LeavePreparing bool
	Committed      bool
}
