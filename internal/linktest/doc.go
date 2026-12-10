// Package linktest is -test-links and -test-configs: it measures the real delay through each
// proxy link, or through the outbounds an Xray config's default traffic goes to, each in a
// throwaway Xray instance, and prints one JSON line per link or config.
package linktest
