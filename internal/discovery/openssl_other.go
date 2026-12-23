//go:build !linux

package discovery

func fileIdentity(path string) (string, bool) {
	return "", false
}

func scanProcOpenSSLLibs() []string {
	return nil
}
