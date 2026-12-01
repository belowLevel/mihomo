package rule

import (
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/rules/common"
	"log"
	"net/netip"
	"path/filepath"
	"testing"
)

func TestGeo(t *testing.T) {
	configFile := filepath.Join(C.Path.HomeDir(), C.Path.Config())
	cfg, err := executor.ParseWithPath(configFile)
	if err != nil {
		log.Fatal(err)
	}
	var geo *common.Geo
	for _, v := range cfg.Rules {
		ruleWrapper, ok := v.(C.RuleWrapper)
		if ok {
			rule := ruleWrapper.Unwrap()
			geo, ok = rule.(*common.Geo)
			if ok {
				break
			}
		}
	}
	if geo == nil {
		log.Fatal("no geo")
	}
	metadata := &C.Metadata{
		Host:  "[::]:443",
		DstIP: netip.IPv6Unspecified(),
	}

	helper := C.RuleMatchHelper{}
	s1, s2 := geo.Match(metadata, helper)
	log.Printf("%v %s", s1, s2)
}
