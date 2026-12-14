package cli

import (
	"reflect"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/alerts"
	"github.com/DeeAjayi/ocluso/internal/store"
)

func TestSavedFor(t *testing.T) {
	prod := store.KubeCluster{Server: "https://prod.example:443", CA: "aa"}
	open := store.KubeCluster{Server: "https://lab.example", Insecure: true}
	plain := store.KubeCluster{Server: "http://old.example", CA: "aa"}
	named := func(c store.KubeCluster, n string) store.KubeCluster { c.Context = n; return c }
	saved := []store.KubeCluster{named(prod, "prod"), named(prod, "prod-web"), named(prod, "prod"), named(open, "lab"), plain}
	otherCA, otherName := prod, prod
	otherCA.CA, otherName.ServerName = "bb", "x"
	noCheck := prod
	noCheck.Insecure = true
	for _, x := range []struct {
		c    store.KubeCluster
		want *alerts.Cluster
	}{
		{prod, &alerts.Cluster{Contexts: []string{"prod", "prod-web"}, Server: prod.Server}},
		{open, &alerts.Cluster{Contexts: []string{"lab"}, Server: open.Server, Unchecked: true}},
		{plain, &alerts.Cluster{Contexts: []string{}, Server: plain.Server, Unchecked: true}},
		{otherCA, nil}, {otherName, nil}, {noCheck, nil},
		{store.KubeCluster{Server: "https://prod.example.evil:443", CA: "aa"}, nil},
	} {
		if got := savedFor(saved, x.c); !reflect.DeepEqual(got, x.want) {
			t.Errorf("%+v: got %+v, want %+v", x.c, got, x.want)
		}
	}
}
