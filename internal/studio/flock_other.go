//go:build !unix

package studio

func acquireLocalLock(string) (func(), error) {
	return func() {}, nil
}
