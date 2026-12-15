package controller

import (
	"context"
	"slices"
	"sort"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/opendatahub-io/ai-gateway-controller/pkg/consumerportal"
	"github.com/opendatahub-io/ai-gateway-controller/pkg/render"
	"github.com/opendatahub-io/ai-gateway-controller/pkg/resolver"
	"github.com/opendatahub-io/ai-gateway-controller/pkg/tenant"
)

func TestGatewayEnvoyFilterPriorities(t *testing.T) {
	const gateway, namespace = "test-gateway", "gateway-system"

	// The default tenant can have both ExternalModels and the consumer portal.
	base, err := render.Build("../../config/manifests/external-model/overlays/odh")
	if err != nil {
		t.Fatal(err)
	}
	resources := render.PostRender(base, render.Params{Namespace: namespace, GatewayName: gateway})
	portal, err := render.Build("../../config/manifests/consumer-portal/base")
	if err != nil {
		t.Fatal(err)
	}
	resources = append(resources, consumerportal.Render(portal, consumerportal.Params{
		GatewayName: gateway, GatewayNamespace: namespace, Namespace: "infra",
	})...)

	// The model reconciler generates route overrides separately from the overlays.
	r := controllerTestClient(t)
	r.ApplyResource = func(_ context.Context, _ client.Client, u unstructured.Unstructured) error {
		resources = append(resources, u)
		return nil
	}
	routes := []resolver.Route{{Model: "demo", Provider: "provider", APIFormat: "openai-chat", Path: "/v1/chat/completions"}}
	if err := r.writeExternalModelRoutes(t.Context(), "", "models", gateway, namespace, routes, nil, nil); err != nil {
		t.Fatal(err)
	}

	byPriority := make(map[int64]string)
	priorities := make(map[string]int64)
	for _, u := range resources {
		if u.GetKind() != "EnvoyFilter" {
			continue
		}
		name := u.GetName()
		target := nestedString(t, u.Object, "spec", "workloadSelector", "labels", "gateway.networking.k8s.io/gateway-name")
		if u.GetNamespace() != namespace || target != gateway {
			t.Fatalf("%s targets %s/%s, want %s/%s", name, u.GetNamespace(), target, namespace, gateway)
		}
		priority, found, err := unstructured.NestedInt64(u.Object, "spec", "priority")
		if err != nil || !found || priority <= 0 {
			t.Fatalf("%s needs a positive priority after Kuadrant, got %d (found=%t, err=%v)", name, priority, found, err)
		}
		if other, ok := byPriority[priority]; ok {
			t.Errorf("%s and %s share priority %d on %s", other, name, priority, gateway)
		}
		byPriority[priority] = name
		priorities[name] = priority
	}

	// Istio breaks ties by creation time, which changes on filter recreation.
	shared := priorities[tenant.PayloadProcessingName]
	external := priorities[tenant.PayloadProcessingExternalModelFilterName]
	overrides := priorities[tenant.PayloadProcessingExternalModelEnvoyFilterName("")]
	if shared <= 0 || shared >= external || external >= overrides {
		t.Errorf("want shared < external model < route overrides, got %d, %d, %d", shared, external, overrides)
	}
	if _, ok := priorities["maas-consumer-portal-extproc-bypass"]; !ok {
		t.Error("missing consumer portal bypass filter")
	}
}

func TestGatewayHTTPFilterOrderRunsSharedPostAuthBeforeExternalModel(t *testing.T) {
	const gateway, namespace = "test-gateway", "gateway-system"

	base, err := render.Build("../../config/manifests/external-model/overlays/odh")
	if err != nil {
		t.Fatal(err)
	}

	tenants := []struct {
		name            string
		tenantID        string
		tenantNamespace string
	}{
		{name: "default tenant", tenantID: "", tenantNamespace: "models-as-a-service"},
		{name: "named tenant", tenantID: "team-a", tenantNamespace: "team-a"},
	}

	anchors := []struct {
		name      string
		subFilter string
	}{
		{name: "istio <=1.25 wasmplugin", subFilter: "extenstions.istio.io/wasmplugin/" + namespace + ".kuadrant-" + gateway},
		{name: "istio 1.26-1.29 wasmplugin", subFilter: "extensions.istio.io/wasmplugin/" + namespace + ".kuadrant-" + gateway},
		{name: "istio >=1.30 trafficextension", subFilter: "extensions.istio.io/trafficextension/" + namespace + ".kuadrant-" + gateway + "~istio-translated-wasmplugin"},
		{name: "rhcl wasm", subFilter: "envoy.filters.http.wasm"},
	}

	for _, tenantCase := range tenants {
		t.Run(tenantCase.name, func(t *testing.T) {
			resources := render.PostRender(base, render.Params{Namespace: namespace, GatewayName: gateway})
			resources, err := tenant.Rename(resources, tenantCase.tenantID, namespace)
			if err != nil {
				t.Fatal(err)
			}
			resources, err = tenant.SplitPostAuthResources(resources, tenantCase.tenantID, namespace, tenantCase.tenantNamespace)
			if err != nil {
				t.Fatal(err)
			}

			var filters []prioritizedEnvoyFilter
			priorities := make(map[string]int64)
			for _, u := range resources {
				if u.GetKind() != "EnvoyFilter" {
					continue
				}
				priority, found, err := unstructured.NestedInt64(u.Object, "spec", "priority")
				if err != nil || !found {
					t.Fatalf("%s priority: found=%t err=%v", u.GetName(), found, err)
				}
				filters = append(filters, prioritizedEnvoyFilter{obj: u, priority: priority})
				priorities[u.GetName()] = priority
			}

			sharedName := tenant.PayloadProcessingEnvoyFilterName(tenantCase.tenantID)
			externalName := tenant.PayloadProcessingExternalModelFilterNameForTenant(tenantCase.tenantID)
			sharedPriority, ok := priorities[sharedName]
			if !ok {
				t.Fatalf("missing EnvoyFilter %s", sharedName)
			}
			externalPriority, ok := priorities[externalName]
			if !ok {
				t.Fatalf("missing EnvoyFilter %s", externalName)
			}
			if sharedPriority <= 0 || sharedPriority >= externalPriority {
				t.Fatalf("want 0 < %s priority < %s priority, got %d and %d", sharedName, externalName, sharedPriority, externalPriority)
			}

			sort.SliceStable(filters, func(i, j int) bool {
				if filters[i].priority != filters[j].priority {
					return filters[i].priority < filters[j].priority
				}
				return filters[i].obj.GetName() < filters[j].obj.GetName()
			})

			for _, tc := range anchors {
				t.Run(tc.name, func(t *testing.T) {
					got := applyHTTPFilterPatches(t, filters, []string{tc.subFilter, "envoy.filters.http.ext_proc", "envoy.filters.http.router"})
					want := []string{
						"envoy.filters.http.ext_proc.ipp-pre",
						"envoy.filters.http.ext_proc.external-model-pre",
						tc.subFilter,
						"envoy.filters.http.ext_proc.ipp",
						"envoy.filters.http.ext_proc.external-model",
						"envoy.filters.http.ext_proc",
						"envoy.filters.http.router",
					}
					if !slices.Equal(got, want) {
						t.Fatalf("resulting HTTP filter chain = %v, want %v", got, want)
					}
				})
			}
		})
	}
}

type prioritizedEnvoyFilter struct {
	obj      unstructured.Unstructured
	priority int64
}

func applyHTTPFilterPatches(t *testing.T, filters []prioritizedEnvoyFilter, initial []string) []string {
	t.Helper()
	chain := slices.Clone(initial)
	for _, ef := range filters {
		patches := nestedSlice(t, ef.obj.Object, "spec", "configPatches")
		for i := range patches {
			patch := nestedMapAt(t, patches, i)
			if patch["applyTo"] != "HTTP_FILTER" {
				continue
			}
			anchor := nestedString(t, patch, "match", "listener", "filterChain", "filter", "subFilter", "name")
			idx := slices.Index(chain, anchor)
			if idx < 0 {
				continue
			}
			op := nestedString(t, patch, "patch", "operation")
			switch op {
			case "INSERT_BEFORE", "INSERT_AFTER":
				name := nestedString(t, patch, "patch", "value", "name")
				if name == "" {
					t.Fatalf("%s HTTP_FILTER %s patch has empty value.name", ef.obj.GetName(), op)
				}
				if op == "INSERT_BEFORE" {
					chain = slices.Insert(chain, idx, name)
				} else {
					chain = slices.Insert(chain, idx+1, name)
				}
			case "REMOVE":
				chain = slices.Delete(chain, idx, idx+1)
			default:
				t.Fatalf("%s HTTP_FILTER patch has unexpected operation %q", ef.obj.GetName(), op)
			}
		}
	}
	return chain
}
