package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"ertrace/internal/analy"
	"ertrace/internal/collect"
)

// ipInfoBatch is the free ip-api.com batch endpoint: plain HTTP, at most 100
// addresses per request and 15 requests per minute.
const ipInfoBatch = "http://ip-api.com/batch?fields=status,message,country,countryCode,regionName,city,isp,org,as,hosting,proxy,query"

// ErrIPInfoUnavailable means the lookup service could not be reached.
var ErrIPInfoUnavailable = errors.New("IP 归属地查询服务不可用")

type ipInfo struct {
	Status      string `json:"status"`
	Message     string `json:"message"`
	Country     string `json:"country"`
	CountryCode string `json:"countryCode"`
	Region      string `json:"regionName"`
	City        string `json:"city"`
	ISP         string `json:"isp"`
	Org         string `json:"org"`
	AS          string `json:"as"`
	Hosting     bool   `json:"hosting"`
	Proxy       bool   `json:"proxy"`
	Query       string `json:"query"`
}

// EnrichGeo fills the Geo field of candidate attacker addresses. Only those
// addresses are sent to the lookup service; nothing else about the host is.
func EnrichGeo(ctx context.Context, ips []analy.IPProfile, client *http.Client) ([]analy.IPProfile, error) {
	var batch [][]string
	for _, ip := range ips {
		// Judge by the address, not only by a flag the caller may not have set.
		if ip.IP == "" || ip.Private || collect.IsPrivateIP(collect.ParseIP(ip.IP)) {
			continue
		}
		if len(batch) == 0 || len(batch[len(batch)-1]) >= 100 {
			batch = append(batch, nil)
		}
		batch[len(batch)-1] = append(batch[len(batch)-1], ip.IP)
	}
	if len(batch) == 0 {
		return ips, nil
	}
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	geo := map[string]map[string]string{}
	for i, group := range batch {
		if i > 0 {
			select { // stay under the 15 requests/minute limit
			case <-time.After(4500 * time.Millisecond):
			case <-ctx.Done():
				return ips, ctx.Err()
			}
		}
		body, _ := json.Marshal(group)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ipInfoBatch, bytes.NewReader(body))
		if err != nil {
			return ips, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return ips, fmt.Errorf("%w: %v", ErrIPInfoUnavailable, err)
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return ips, fmt.Errorf("%w: HTTP %d", ErrIPInfoUnavailable, resp.StatusCode)
		}
		var rows []ipInfo
		if err := json.Unmarshal(raw, &rows); err != nil {
			return ips, fmt.Errorf("%w: %v", ErrIPInfoUnavailable, err)
		}
		for _, r := range rows {
			if r.Status != "success" || r.Query == "" {
				continue
			}
			g := map[string]string{}
			put := func(k, v string) {
				if v != "" {
					g[k] = v
				}
			}
			put("country", r.Country)
			put("region", r.Region)
			put("city", r.City)
			put("isp", r.ISP)
			put("as", strings.TrimPrefix(r.AS, "AS"))
			if r.Hosting {
				g["hosting"] = "是"
			}
			if r.Proxy {
				g["proxy"] = "是"
			}
			geo[r.Query] = g
		}
	}
	out := append([]analy.IPProfile{}, ips...)
	for i := range out {
		if g, ok := geo[out[i].IP]; ok {
			out[i].Geo = g
		}
	}
	return out, nil
}

// GeoLabel renders a one-line location for the report.
func GeoLabel(g map[string]string) string {
	if len(g) == 0 {
		return ""
	}
	parts := []string{g["country"], g["region"], g["city"]}
	var out []string
	for _, p := range parts {
		if p != "" && !containsStr(out, p) {
			out = append(out, p)
		}
	}
	s := strings.Join(out, " ")
	if g["isp"] != "" {
		s += " / " + g["isp"]
	}
	if g["hosting"] == "是" {
		s += "（机房/云主机）"
	}
	return collect.Clip(s, 120)
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
