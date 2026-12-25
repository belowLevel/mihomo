package mmdb

import (
	"fmt"
	"net"
	"strings"

	"github.com/metacubex/mihomo/log"
	"github.com/oschwald/maxminddb-golang"
)

type geoip2Country struct {
	Country struct {
		IsoCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

type IPReader struct {
	*maxminddb.Reader
	databaseType
}

type ASNReader struct {
	*maxminddb.Reader
}

type GeoReader struct {
	*maxminddb.Reader
}

type GeoLite2 struct {
	AutonomousSystemNumber       uint32 `maxminddb:"autonomous_system_number"`
	AutonomousSystemOrganization string `maxminddb:"autonomous_system_organization"`
}

type IPInfo struct {
	ASN  string `maxminddb:"asn"`
	Name string `maxminddb:"name"`
}

type City struct {
	Country      string `maxminddb:"country"`
	Province     string `maxminddb:"province"`
	City         string `maxminddb:"city"`
	District     string `maxminddb:"district"`
	IsoCode      string `maxminddb:"iso_code"`
	Organization string `maxminddb:"organization"`
}

func (r IPReader) LookupCode(ipAddress net.IP) []string {
	switch r.databaseType {
	case typeMaxmind:
		var country geoip2Country
		_ = r.Lookup(ipAddress, &country)
		if country.Country.IsoCode == "" {
			return []string{}
		}
		return []string{strings.ToLower(country.Country.IsoCode)}

	case typeSing:
		var code string
		_ = r.Lookup(ipAddress, &code)
		if code == "" {
			return []string{}
		}
		return []string{code}

	case typeMetaV0:
		var record any
		_ = r.Lookup(ipAddress, &record)
		switch record := record.(type) {
		case string:
			return []string{record}
		case []any: // lookup returned type of slice is []any
			result := make([]string, 0, len(record))
			for _, item := range record {
				result = append(result, item.(string))
			}
			return result
		}
		return []string{}

	default:
		panic(fmt.Sprint("unknown geoip database type:", r.databaseType))
	}
}

func (r ASNReader) LookupASN(ip net.IP) (string, string) {
	switch r.Metadata.DatabaseType {
	case "GeoLite2-ASN", "DBIP-ASN-Lite (compat=GeoLite2-ASN)":
		var result GeoLite2
		_ = r.Lookup(ip, &result)
		return fmt.Sprint(result.AutonomousSystemNumber), result.AutonomousSystemOrganization
	case "ipinfo generic_asn_free.mmdb":
		var result IPInfo
		_ = r.Lookup(ip, &result)
		return result.ASN[2:], result.Name
	default:
		log.Warnln("Unsupported ASN type: %s", r.Metadata.DatabaseType)
	}
	return "", ""
}

func (r GeoReader) LookupGeo(ip net.IP) (string, string) {
	var res City
	_ = r.Lookup(ip, &res)
	var bf strings.Builder
	strs := make([]string, 5)
	idx := 0
	if res.Country != "" {
		strs[idx] = res.Country
		idx++
	}
	if res.Province != "" {
		strs[idx] = res.Province
		idx++
	}
	if res.City != "" {
		strs[idx] = res.City
		idx++
	}
	if res.District != "" {
		strs[idx] = res.District
		idx++
	}
	if res.Organization != "" {
		strs[idx] = res.Organization
	}

	for i, v := range strs {
		if v == "" {
			break
		}
		if i != 0 {
			bf.WriteString("-")
		}
		bf.WriteString(v)
	}
	return res.IsoCode, bf.String()
}
