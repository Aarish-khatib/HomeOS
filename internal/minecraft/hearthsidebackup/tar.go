package hearthsidebackup

import (
	"archive/tar"
	"io"
	"strings"
)

type tarAdapter struct {
	reader *tar.Reader
}

func newTarStream(reader io.Reader) tarStream {
	return &tarAdapter{reader: tar.NewReader(reader)}
}

func (adapter *tarAdapter) next() (*memberHeader, error) {
	header, err := adapter.reader.Next()
	if err != nil {
		return nil, err
	}
	return &memberHeader{
		name: header.Name, linkname: header.Linkname, typeflag: header.Typeflag,
		size: header.Size, body: adapter.reader, sparse: hasSparsePAX(header.PAXRecords),
	}, nil
}

func hasSparsePAX(records map[string]string) bool {
	for key := range records {
		if strings.HasPrefix(key, "GNU.sparse.") || key == "SCHILY.realsize" {
			return true
		}
	}
	return false
}
