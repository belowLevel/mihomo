package common

import (
	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/mmdb"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	"golang.org/x/exp/slices"
	"net/netip"
	"strings"
)

type Geo struct {
	Base
	country     string
	adapter     string
	noResolveIP bool
}

func (a *Geo) Match(metadata *C.Metadata, helper C.RuleMatchHelper) (bool, string) {
	if len(metadata.DstGeoIP) <= 0 {
		if !a.noResolveIP && helper.ResolveIP != nil {
			helper.ResolveIP()
		}

		ip := metadata.DstIP
		if !ip.IsValid() {
			return false, ""
		}
		if a.country == "lan" {
			return a.isLan(metadata.DstIP), a.adapter
		}
		if ip.IsUnspecified() {
			return false, ""
		}
		iso, geostr := mmdb.GeoInstance().LookupGeo(ip.AsSlice())
		if iso == "" {
			return false, ""
		}
		iso = strings.ToLower(iso)
		metadata.Process = geostr
		metadata.DstGeoIP = []string{iso}
	}

	if slices.Contains(metadata.DstGeoIP, a.country) {
		return true, a.adapter
	}
	return false, ""
}

func (a *Geo) RuleType() C.RuleType {
	return C.Geo
}

func (a *Geo) Adapter() string {
	return a.adapter
}

func (a *Geo) Payload() string {
	return a.country
}
func (g *Geo) isLan(ip netip.Addr) bool {
	return ip.IsPrivate() ||
		ip.IsUnspecified() ||
		ip.IsLoopback() ||
		ip.IsMulticast() ||
		ip.IsLinkLocalUnicast()
}

func NewGeo(country string, adapter string, noResolveIP bool) (*Geo, error) {
	if err := geodata.InitGeo(); err != nil {
		log.Errorln("can't initial Geo: %s", err)
		return nil, err
	}

	country = strings.ToLower(country)

	return &Geo{
		Base:        Base{},
		country:     country,
		adapter:     adapter,
		noResolveIP: noResolveIP,
	}, nil
}

var _ C.Rule = (*Geo)(nil)
