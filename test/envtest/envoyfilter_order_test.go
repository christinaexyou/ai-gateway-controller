//go:build envtest

package envtest_test

import (
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/opendatahub-io/ai-gateway-controller/pkg/tenant"
)

type reconciledEnvoyFilter struct {
	obj      *unstructured.Unstructured
	priority int64
}

// testEnvoyFilterOrdering verifies that the EnvoyFilters reconciled in
// a Praxis tenant with an ExternalModel and an attached guardrail
// have strictly increasing positive priorities and apply in an order
// that runs shared pre/post-auth IPP filters before the ExternalModel filters.
func testEnvoyFilterOrdering(t *testing.T, c client.Client) {
	t.Helper()
	const namespace = "envoyfilter-ordering"
	maas := maasFixture{client: c}
	maas.existingPraxisTenant(t, namespace)
	awaitPraxisInstalled(t, c, namespace)
	provider := createProvider(t, c, namespace)
	model := externalModel("model", namespace,
		withModelName("chat"),
		withProviderModel(provider.Name, "chat"),
	)
	require.NoError(t, c.Create(t.Context(), model))
	routeName := awaitModelPublished(t, c, model, provider)
	awaitGuardrailEnforced(t, c, namespace)

	sharedName := tenant.PayloadProcessingEnvoyFilterName(namespace)
	externalFiltersName := tenant.PayloadProcessingExternalModelFilterNameForTenant(namespace)
	externalRoutesName := tenant.PayloadProcessingExternalModelEnvoyFilterName(namespace)

	var shared, externalFilters, externalRoutes reconciledEnvoyFilter
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		shared = readReconciledEnvoyFilter(t, collect, c, sharedName)
		externalFilters = readReconciledEnvoyFilter(t, collect, c, externalFiltersName)
		externalRoutes = readReconciledEnvoyFilter(t, collect, c, externalRoutesName)

		require.Positive(collect, shared.priority, "%s must run after Kuadrant", sharedName)
		require.Less(collect, shared.priority, externalFilters.priority,
			"%s priority must be strictly less than %s so ipp anchors exist before ExternalModel patches apply",
			sharedName, externalFiltersName)
		require.Less(collect, externalFilters.priority, externalRoutes.priority,
			"%s priority must be strictly less than %s so per-route overrides win over the route-wide default disable",
			externalFiltersName, externalRoutesName)
	}, eventuallyTimeout, pollInterval, "all three tenant EnvoyFilters must be reconciled with strictly increasing priorities")

	assertExternalModelDefaultRouteDisable(t, externalFilters.obj)
	assertExternalModelRouteOverride(t, externalRoutes.obj, namespace+"."+routeName+".")

	// Start in reverse order before priority sorting to prove priority alone
	// determines patch order (Istio breaks ties by creation timestamp).
	filters := []reconciledEnvoyFilter{externalRoutes, externalFilters, shared}
	sort.SliceStable(filters, func(i, j int) bool {
		return filters[i].priority < filters[j].priority
	})

	anchors := []struct {
		name      string
		subFilter string
	}{
		{name: "istio <=1.25 wasmplugin", subFilter: "extenstions.istio.io/wasmplugin/" + gatewayNamespace + ".kuadrant-" + gatewayName},
		{name: "istio 1.26-1.29 wasmplugin", subFilter: "extensions.istio.io/wasmplugin/" + gatewayNamespace + ".kuadrant-" + gatewayName},
		{name: "istio >=1.30 trafficextension", subFilter: "extensions.istio.io/trafficextension/" + gatewayNamespace + ".kuadrant-" + gatewayName + "~istio-translated-wasmplugin"},
		{name: "rhcl wasm", subFilter: "envoy.filters.http.wasm"},
	}

	for _, anchor := range anchors {
		t.Run(anchor.name+"/with EPP ahead of auth", func(t *testing.T) {
			initial := []string{
				"envoy.filters.http.ext_proc",
				anchor.subFilter,
				"envoy.filters.http.header_to_metadata.identity",
				"envoy.filters.http.router",
			}
			got := applyReconciledHTTPFilters(t, filters, initial)
			want := []string{
				"envoy.filters.http.ext_proc.ipp-pre",
				"envoy.filters.http.ext_proc.external-model-pre",
				anchor.subFilter,
				"envoy.filters.http.ext_proc.ipp",
				"envoy.filters.http.ext_proc.external-model",
				"envoy.filters.http.header_to_metadata.identity",
				"envoy.filters.http.ext_proc",
				"envoy.filters.http.router",
			}
			require.Equal(t, want, got)
		})

		t.Run(anchor.name+"/without InferencePool", func(t *testing.T) {
			initial := []string{
				anchor.subFilter,
				"envoy.filters.http.router",
			}
			got := applyReconciledHTTPFilters(t, filters, initial)
			want := []string{
				"envoy.filters.http.ext_proc.ipp-pre",
				"envoy.filters.http.ext_proc.external-model-pre",
				anchor.subFilter,
				"envoy.filters.http.ext_proc.ipp",
				"envoy.filters.http.ext_proc.external-model",
				"envoy.filters.http.ext_proc",
				"envoy.filters.http.router",
			}
			require.Equal(t, want, got)
		})
	}
}

func readReconciledEnvoyFilter(t *testing.T, collect *assert.CollectT, c client.Client, name string) reconciledEnvoyFilter {
	t.Helper()
	ef := &unstructured.Unstructured{}
	ef.SetAPIVersion("networking.istio.io/v1alpha3")
	ef.SetKind("EnvoyFilter")
	require.NoError(collect, c.Get(t.Context(), client.ObjectKey{Namespace: gatewayNamespace, Name: name}, ef))

	target, found, err := unstructured.NestedString(ef.Object, "spec", "workloadSelector", "labels", "gateway.networking.k8s.io/gateway-name")
	require.NoError(collect, err)
	require.True(collect, found, "%s missing gateway workloadSelector", name)
	require.Equal(collect, gatewayName, target, "%s targets wrong gateway", name)

	priority, found, err := unstructured.NestedInt64(ef.Object, "spec", "priority")
	require.NoError(collect, err)
	require.True(collect, found, "%s missing spec.priority", name)
	return reconciledEnvoyFilter{obj: ef, priority: priority}
}

// assertExternalModelDefaultRouteDisable verifies that the ExternalModel filter
// disables both external-model ExtProc filters by default across all routes
// (action: ANY, no route name) so only controller-owned per-route overrides
// enable them.
func assertExternalModelDefaultRouteDisable(t *testing.T, ef *unstructured.Unstructured) {
	t.Helper()
	patches, found, err := unstructured.NestedSlice(ef.Object, "spec", "configPatches")
	require.NoError(t, err)
	require.True(t, found)

	disabledPre, disabledPost := false, false
	for _, raw := range patches {
		patch, ok := raw.(map[string]any)
		require.True(t, ok, "config patch = %T, want map", raw)
		if patch["applyTo"] != "HTTP_ROUTE" {
			continue
		}

		action, hasAction, nestedErr := unstructured.NestedString(patch, "match", "routeConfiguration", "vhost", "route", "action")
		require.NoError(t, nestedErr)
		routeName, hasRouteName, nestedErr := unstructured.NestedString(patch, "match", "routeConfiguration", "vhost", "route", "name")
		require.NoError(t, nestedErr)
		if !hasAction || action != "ANY" || (hasRouteName && routeName != "") {
			continue
		}

		d, f, nestedErr := unstructured.NestedBool(patch, "patch", "value", "typed_per_filter_config", "envoy.filters.http.ext_proc.external-model-pre", "disabled")
		require.NoError(t, nestedErr)
		if f && d {
			disabledPre = true
		}

		d, f, nestedErr = unstructured.NestedBool(patch, "patch", "value", "typed_per_filter_config", "envoy.filters.http.ext_proc.external-model", "disabled")
		require.NoError(t, nestedErr)
		if f && d {
			disabledPost = true
		}
	}
	require.True(t, disabledPre, "%s must disable external-model-pre across all routes (action: ANY)", ef.GetName())
	require.True(t, disabledPost, "%s must disable external-model across all routes (action: ANY)", ef.GetName())
}

// assertExternalModelRouteOverride verifies that the higher-priority route
// override patch targets the published ExternalModel HTTPRoute, re-enables
// external-model and external-model-pre via ExtProcPerRoute overrides,
// disables ipp-pre, and keeps ipp enabled while a guardrail is attached.
func assertExternalModelRouteOverride(t *testing.T, ef *unstructured.Unstructured, routePrefix string) {
	t.Helper()
	patches, found, err := unstructured.NestedSlice(ef.Object, "spec", "configPatches")
	require.NoError(t, err)
	require.True(t, found)
	require.NotEmpty(t, patches)

	for _, raw := range patches {
		patch, ok := raw.(map[string]any)
		require.True(t, ok, "route patch = %T, want map", raw)
		require.Equal(t, "HTTP_ROUTE", patch["applyTo"])

		routeName, hasRouteName, nestedErr := unstructured.NestedString(patch, "match", "routeConfiguration", "vhost", "route", "name")
		require.NoError(t, nestedErr)
		require.True(t, hasRouteName, "route override must match an explicit route name")
		require.True(t, strings.HasPrefix(routeName, routePrefix),
			"route override matched %q, want prefix %q", routeName, routePrefix)

		perFilter, found, nestedErr := unstructured.NestedMap(patch, "patch", "value", "typed_per_filter_config")
		require.NoError(t, nestedErr)
		require.True(t, found)

		for _, filterName := range []string{
			"envoy.filters.http.ext_proc.external-model-pre",
			"envoy.filters.http.ext_proc.external-model",
		} {
			disabled, hasDisabled, err := unstructured.NestedBool(perFilter, filterName, "disabled")
			require.NoError(t, err)
			require.False(t, hasDisabled && disabled, "route override must not disable %s", filterName)

			overrides, hasOverrides, err := unstructured.NestedMap(perFilter, filterName, "overrides")
			require.NoError(t, err)
			require.True(t, hasOverrides, "route override must set overrides to re-enable %s", filterName)
			require.NotEmpty(t, overrides, "route override for %s must be non-empty", filterName)
		}

		ippPreDisabled, found, nestedErr := unstructured.NestedBool(perFilter, "envoy.filters.http.ext_proc.ipp-pre", "disabled")
		require.NoError(t, nestedErr)
		require.True(t, found && ippPreDisabled, "route override must disable ipp-pre")

		ippDisabled, found, nestedErr := unstructured.NestedBool(perFilter, "envoy.filters.http.ext_proc.ipp", "disabled")
		require.NoError(t, nestedErr)
		require.False(t, found && ippDisabled, "route override must leave ipp enabled when a guardrail is attached")
	}
}

func applyReconciledHTTPFilters(t *testing.T, filters []reconciledEnvoyFilter, initial []string) []string {
	t.Helper()
	chain := slices.Clone(initial)
	for _, ef := range filters {
		patches, found, err := unstructured.NestedSlice(ef.obj.Object, "spec", "configPatches")
		require.NoError(t, err)
		require.True(t, found)
		for _, raw := range patches {
			patch, ok := raw.(map[string]any)
			require.True(t, ok, "config patch = %T, want map", raw)
			if patch["applyTo"] != "HTTP_FILTER" {
				continue
			}
			anchor, found, err := unstructured.NestedString(patch, "match", "listener", "filterChain", "filter", "subFilter", "name")
			require.NoError(t, err)
			require.True(t, found)
			idx := slices.Index(chain, anchor)
			if idx < 0 {
				continue
			}
			op, found, err := unstructured.NestedString(patch, "patch", "operation")
			require.NoError(t, err)
			require.True(t, found)
			switch op {
			case "INSERT_BEFORE", "INSERT_AFTER":
				name, found, err := unstructured.NestedString(patch, "patch", "value", "name")
				require.NoError(t, err)
				require.True(t, found)
				require.NotEmpty(t, name, "%s HTTP_FILTER %s patch has empty value.name", ef.obj.GetName(), op)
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
