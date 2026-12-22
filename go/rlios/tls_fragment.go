package rlios

// modernFragments writes the two TLS fragmentation switches of a config as the one method sing-box 1.15 takes: it
// refuses a config that has both, which profiles and rules saved earlier can carry. Segments win, as on Android.
func modernFragments(v any) {
	switch v := v.(type) {
	case []any:
		for _, item := range v {
			modernFragments(item)
		}
	case []map[string]any:
		for _, item := range v {
			modernFragments(item)
		}
	case map[string]any:
		for _, k := range [][2]string{{"fragment", "record_fragment"}, {"tls_fragment", "tls_record_fragment"}} {
			segment, named := v[k[0]].(bool)
			record, _ := v[k[1]].(bool)
			if _, ok := v[k[1]]; ok {
				delete(v, k[1])
			}
			if named {
				delete(v, k[0])
			}
			if _, method := v[k[0]].(string); method {
				continue
			}
			if segment {
				v[k[0]] = "segment"
			} else if record {
				v[k[0]] = "record"
			}
		}
		for _, item := range v {
			modernFragments(item)
		}
	}
}
