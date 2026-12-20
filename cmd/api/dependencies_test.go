package main

import (
	"reflect"
	"testing"
)

func TestBuildCountryDependenciesOrdersCountriesRolesAndEdges(t *testing.T) {
	got := buildCountryDependencies([]countryDependencyRow{
		{Kind: "edge", Country: "MY", Role: "dns", ASN: 2, Label: "Small", Location: "MY", N: 5},
		{Kind: "edge", Country: "MY", Role: "hosting", ASN: 1, Label: "Small", Location: "US", N: 3},
		{Kind: "edge", Country: "MY", Role: "hosting", ASN: 4, Label: "Big", Location: "MY", N: 9},
		{Kind: "role", Country: "MY", Role: "mail", N: 10},
		{Kind: "role", Country: "MY", Role: "hosting", N: 100, A: 80, B: 5, C: 10},
		{Kind: "country", Country: "MY", Label: "gov.my", N: 100},
		{Kind: "country", Country: "ID", Label: "go.id,mil.id", N: 400},
	})

	if len(got.Countries) != 2 || got.Countries[0].Country != "ID" || got.Countries[1].Country != "MY" {
		t.Fatalf("countries must be ordered by domains descending, got %+v", got.Countries)
	}
	if want := []string{"go.id", "mil.id"}; !reflect.DeepEqual(got.Countries[0].TLDs, want) {
		t.Fatalf("TLDs = %v, want %v", got.Countries[0].TLDs, want)
	}
	my := got.Countries[1]
	if my.Roles[0].Role != "hosting" || my.Roles[1].Role != "mail" {
		t.Fatalf("roles must follow hosting, dns, mail order, got %+v", my.Roles)
	}
	if my.Roles[0].Domestic != 80 || my.Roles[0].Mixed != 5 || my.Roles[0].Foreign != 10 {
		t.Fatalf("hosting split lost: %+v", my.Roles[0])
	}
	// Within a role the largest edge comes first; roles keep their fixed order.
	order := []int64{my.Edges[0].ASN, my.Edges[1].ASN, my.Edges[2].ASN}
	if want := []int64{4, 1, 2}; !reflect.DeepEqual(order, want) {
		t.Fatalf("edge ASN order = %v, want %v", order, want)
	}
	if got.Countries[0].Edges == nil || got.Countries[0].Roles == nil {
		t.Fatal("empty slices must stay non-nil so the JSON has [] rather than null")
	}
}
