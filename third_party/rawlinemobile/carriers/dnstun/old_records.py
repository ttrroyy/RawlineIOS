"""VayDNS servers before v0.3.0 send A and AAAA records without numbers, which the library of later versions only
reports. Reads them as those versions did: in the order in which they came."""
import sys
from pathlib import Path

path = Path(sys.argv[1]) / 'client/dns.go'
text = path.read_text(encoding='utf-8')
old = '''		if err != nil {
			return nil, errNoTunnelAnswer
		}
		return payload, nil
'''
assert text.count(old) == 1, 'VayDNS changed its A and AAAA answers'
text = text.replace(old, '''		if err != nil && (fromOldServer(resp, rrType) || len(chunks) == 1 && len(bytes.Trim(chunks[0], "\\x00")) == 0) {
			payload, err = unnumberedPayload(chunks)
		}
''' + old)
warning = 'log.Warnf("the server is too old for the record types a and aaaa; it must be v0.3.0 or later")'
assert text.count('payload == nil && !c.oldServer.Load()') == 1 and text.count(warning) == 1
text += '''
// unnumberedPayload joins the A or AAAA records of a server before v0.3.0: two bytes of length, the payload, zeros.
// One record of zeros is its answer without a payload.
func unnumberedPayload(chunks [][]byte) ([]byte, error) {
	data := bytes.Join(chunks, nil)
	if len(data) < 2 {
		return nil, errNoTunnelAnswer
	}
	n := int(data[0])<<8 | int(data[1])
	if len(data)-2 < n {
		return nil, errNoTunnelAnswer
	}
	return data[2 : 2+n], nil
}
'''
path.write_text(text, encoding='utf-8', newline='\n')
