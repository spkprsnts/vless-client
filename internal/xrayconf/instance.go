package xrayconf

import (
	applog "github.com/xtls/xray-core/app/log"
	xserial "github.com/xtls/xray-core/common/serial"
)

// WithoutLogApp drops Xray's log app from a built config. Each instance's log app would
// otherwise register itself as the process-wide log handler (writing to stdout), replacing the
// one linktest.RunLinks installed, and silence all logging once that instance closes.
func WithoutLogApp(apps []*xserial.TypedMessage) []*xserial.TypedMessage {
	kept := apps[:0]
	for _, app := range apps {
		if inst, err := app.GetInstance(); err == nil {
			if _, ok := inst.(*applog.Config); ok {
				continue
			}
		}
		kept = append(kept, app)
	}
	return kept
}
