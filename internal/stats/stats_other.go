//go:build !linux

package stats

import "github.com/xtls/xray-core/core"

func Start(_ string, _ *core.Instance, _ []string, _ bool) {}
