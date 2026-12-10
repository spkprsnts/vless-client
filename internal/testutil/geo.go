package testutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

// WriteGeoDat writes a geosite (or, with ip, geoip) file with the given codes into dir.
func WriteGeoDat(t *testing.T, dir, name string, ip bool, codes ...string) {
	t.Helper()
	var msg proto.Message
	if ip {
		list := &geodata.GeoIPList{}
		for _, c := range codes {
			list.Entry = append(list.Entry, &geodata.GeoIP{Code: c, Cidr: []*geodata.CIDR{{Ip: []byte{10, 0, 0, 0}, Prefix: 8}}})
		}
		msg = list
	} else {
		list := &geodata.GeoSiteList{}
		for _, c := range codes {
			list.Entry = append(list.Entry, &geodata.GeoSite{Code: c, Domain: []*geodata.Domain{{Type: geodata.Domain_Domain, Value: strings.ToLower(c) + ".example"}}})
		}
		msg = list
	}
	data, err := proto.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// SetupGeo writes the test geo set (geosite RU, CATEGORY-ADS-ALL; geoip RU, PRIVATE) into a new
// assets directory.
func SetupGeo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	WriteGeoDat(t, dir, "geosite.dat", false, "RU", "CATEGORY-ADS-ALL")
	WriteGeoDat(t, dir, "geoip.dat", true, "RU", "PRIVATE")
	t.Setenv("XRAY_LOCATION_ASSET", dir)
	return dir
}

// WriteGeoFiles writes minimal geosite.dat/geoip.dat with the codes the test config uses into a
// temporary directory and points Xray's asset lookup at it.
func WriteGeoFiles(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	site, err := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{
		{Code: "CATEGORY-ADS-ALL", Domain: []*geodata.Domain{{Type: geodata.Domain_Domain, Value: "ads.example"}}},
		{Code: "GOOGLE", Domain: []*geodata.Domain{{Type: geodata.Domain_Domain, Value: "google.com"}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	ip, err := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{
		{Code: "PRIVATE", Cidr: []*geodata.CIDR{{Ip: []byte{10, 0, 0, 0}, Prefix: 8}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"geosite.dat": site, "geoip.dat": ip} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("XRAY_LOCATION_ASSET", dir)
}
