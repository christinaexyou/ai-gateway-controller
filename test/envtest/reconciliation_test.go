//go:build envtest

package envtest_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	inferencev1alpha1 "github.com/opendatahub-io/ai-gateway-controller/api/inference/v1alpha1"
	"github.com/opendatahub-io/ai-gateway-controller/pkg/tenant"
)

func TestControlPlane(t *testing.T) {
	c := startControlPlane(t)

	t.Run("guardrail timeouts remain readable by typed clients", func(t *testing.T) {
		testGuardrailTimeoutAdmission(t, c)
	})

	t.Run("guardrails require exactly one provider", func(t *testing.T) {
		testGuardrailProviderAdmission(t, c)
	})

	t.Run("shipped permissions cover credential copies and reference grants", func(t *testing.T) {
		testShippedPermissions(t, c)
	})

	testGuardrailBinding(t, c)

	t.Run("adding and deleting an external model manages its routing", func(t *testing.T) {
		// Given an existing Praxis tenant with a configured provider.
		const namespace = "model-publication"
		maas := maasFixture{client: c}
		maas.existingPraxisTenant(t, namespace)
		awaitPraxisInstalled(t, c, namespace)
		provider := createProvider(t, c, namespace)

		// When a user adds a model using that provider.
		model := externalModel("model", namespace,
			withModelName("chat"),
			withProviderModel(provider.Name, "chat"),
		)
		require.NoError(t, c.Create(t.Context(), model))

		// Then the requested model/provider mapping and its workload are configured.
		routeName := awaitModelPublished(t, c, model, provider)

		// When the user deletes that model.
		require.NoError(t, c.Delete(t.Context(), model))

		// Then its routing and workload are removed and the finalizer releases it.
		awaitModelRemoved(t, c, model, routeName)
	})

	t.Run("an attached guardrail is enforced on ExternalModel routes until it is detached", func(t *testing.T) {
		const namespace = "guardrail-enforcement"
		maas := maasFixture{client: c}
		maas.existingPraxisTenant(t, namespace)
		awaitPraxisInstalled(t, c, namespace)
		provider := createProvider(t, c, namespace)
		model := externalModel("model", namespace,
			withModelName("chat"),
			withProviderModel(provider.Name, "chat"),
		)
		require.NoError(t, c.Create(t.Context(), model))
		awaitModelPublished(t, c, model, provider)
		attachment := awaitGuardrailEnforced(t, c, namespace)
		awaitGuardrailDetached(t, c, namespace, attachment)
	})

	t.Run("ExternalModel EnvoyFilters are ordered after the shared IPP filters", func(t *testing.T) {
		testEnvoyFilterOrdering(t, c)
	})

	t.Run("an ExtProc concurrency override reaches the gateway before the resync", func(t *testing.T) {
		// Given an existing Praxis tenant on the default ExtProc concurrency budget.
		const namespace = "extproc-concurrency"
		maas := maasFixture{client: c}
		maas.existingPraxisTenant(t, namespace)
		awaitPraxisInstalled(t, c, namespace)
		awaitExtProcMaxRequests(t, c, namespace, tenant.DefaultExtProcMaxRequests, eventuallyTimeout)

		// When an operator raises it with the experimental annotation.
		annotateTenantConfig(t, c, namespace, tenant.AnnotationExtProcMaxRequests, "64")

		// Then the gateway uses it within eventTimeout, before any requeue the
		// first passes may have left pending and well before the suite's
		// one-minute resync. Annotations do not bump the generation, so only
		// the watch predicate can bring it in that fast.
		awaitExtProcMaxRequests(t, c, namespace, 64, eventTimeout)

		// When the operator removes the annotation.
		annotateTenantConfig(t, c, namespace, tenant.AnnotationExtProcMaxRequests, "")

		// Then the default budget is restored just as quickly.
		awaitExtProcMaxRequests(t, c, namespace, tenant.DefaultExtProcMaxRequests, eventTimeout)
	})

	t.Run("a tenant waiting for the IPP handoff installs Praxis when maas signals cleanup-complete", func(t *testing.T) {
		// Given a Praxis tenant whose legacy IPP cleanup has not been signalled.
		const namespace = "handoff-signal"
		maas := maasFixture{client: c}
		maas.praxisTenant(t, namespace, "")
		awaitTenantConfigState(t, c, namespace, "the tenant reconcile must reach the handoff wait",
			func(mtc *unstructured.Unstructured) bool {
				return controllerutil.ContainsFinalizer(mtc, tenant.PraxisCleanupFinalizer)
			})
		installed, err := praxisInstalled(t.Context(), c, namespace)
		require.NoError(t, err)
		require.False(t, installed, "Praxis installed before the handoff signal")

		// When maas-controller signals that the legacy cleanup is complete.
		annotateTenantConfig(t, c, namespace, tenant.AnnotationPayloadProcessingStatus, tenant.PayloadProcessingStatusCleanupComplete)

		// Then the signal's own event installs Praxis; no requeue is due in time.
		awaitPraxisInstalledWithin(t, c, namespace, eventTimeout)
	})

	t.Run("a tenant blocked by a leftover IPP plugins ConfigMap installs Praxis once it is removed", func(t *testing.T) {
		// Given a leftover IPP plugins ConfigMap an operator has taken over,
		// left behind by a raced handoff.
		const namespace = "plugins-migration-gate"
		leftover := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:        tenant.PayloadProcessingPluginsConfigMapForTenant(namespace),
				Namespace:   gatewayNamespace,
				Annotations: map[string]string{tenant.AnnotationManaged: "false"},
			},
			// The IPP post-processing key the migration gate recognises.
			Data: map[string]string{"custom-ipp-config.yaml": "kind: PayloadProcessorConfig\n"},
		}
		require.NoError(t, c.Create(t.Context(), leftover))
		maas := maasFixture{client: c}
		maas.existingPraxisTenant(t, namespace)

		// The handoff is claimed, but the gate refuses to overwrite the leftover.
		awaitTenantConfigState(t, c, namespace, "the tenant reconcile must claim the handoff",
			func(mtc *unstructured.Unstructured) bool {
				return mtc.GetAnnotations()[tenant.AnnotationPayloadProcessingStatus] == tenant.PayloadProcessingStatusSteady
			})
		assert.Never(t, func() bool {
			installed, err := praxisInstalled(t.Context(), c, namespace)
			return err != nil || installed
		}, time.Second, pollInterval, "Praxis installed over a leftover IPP plugins ConfigMap, or its Deployment could not be read")

		// When the operator removes the leftover.
		require.NoError(t, c.Delete(t.Context(), leftover))

		// Then its delete event installs Praxis; the gate has no requeue due.
		awaitPraxisInstalledWithin(t, c, namespace, eventTimeout)
	})

	t.Run("a terminating tenant stops reporting its models ready but keeps them routed", func(t *testing.T) {
		// Given a model published through an existing Praxis tenant.
		const namespace = "tenant-termination"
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

		// When MaaS starts deleting the tenant's AITenant.
		maas.terminatingTenant(t, namespace)

		// Then the model reports its tenant not ready and keeps its routing.
		awaitModelTenantNotReady(t, c, model, routeName)
	})
}

func TestRejectedAttachedModelsKeepStableStatus(t *testing.T) {
	c := startControlPlane(t)
	const namespace = "model-rejections"
	maas := maasFixture{client: c}
	maas.existingPraxisTenant(t, namespace)
	awaitPraxisInstalled(t, c, namespace)
	provider := createProvider(t, c, namespace)

	// One routable model keeps the tenant publishing its overlay.
	healthy := externalModel("healthy", namespace, withModelName("healthy"), withProviderModel(provider.Name, "healthy"))
	require.NoError(t, c.Create(t.Context(), healthy))
	awaitModelPublished(t, c, healthy, provider)

	// Each attached model repeats its provider, independently of the other.
	gateway := inferencev1alpha1.NamespacedObjectReference{Name: gatewayName, Namespace: gatewayNamespace}
	for _, name := range []string{"first", "second"} {
		model := externalModel(name, namespace, withModelName(name),
			withProviderModel(provider.Name, name), withProviderModel(provider.Name, name))
		model.Spec.GatewayRefs = []inferencev1alpha1.NamespacedObjectReference{gateway}
		require.NoError(t, c.Create(t.Context(), model))
		// Wait for the model's own gateway result before measuring writes.
		require.EventuallyWithT(t, func(collect *assert.CollectT) {
			var actual inferencev1alpha1.ExternalModel
			require.NoError(collect, c.Get(t.Context(), client.ObjectKeyFromObject(model), &actual))
			require.Len(collect, actual.Status.Gateways, 1)
			result := actual.Status.Gateways[0]
			require.Equal(collect, gateway, result.NamespacedObjectReference)
			ready := apimeta.FindStatusCondition(result.Conditions, "Ready")
			require.NotNil(collect, ready)
			require.Equal(collect, actual.Generation, ready.ObservedGeneration)
			require.Equal(collect, metav1.ConditionFalse, ready.Status)
			require.Equal(collect, "InvalidProviderRef", ready.Reason)
		}, eventuallyTimeout, pollInterval, "%s must report its gateway rejection", name)
	}

	// Retries may continue, but the two models must not rewrite each other's status.
	key := client.ObjectKey{Namespace: namespace, Name: "first"}
	var got inferencev1alpha1.ExternalModel
	require.NoError(t, c.Get(t.Context(), key, &got))
	requireStableModelVersion(t, c, &got)
	ready := apimeta.FindStatusCondition(got.Status.Conditions, "Ready")
	require.NotNil(t, ready)
	require.Equal(t, metav1.ConditionFalse, ready.Status)
	require.Equal(t, "InvalidProviderRef", ready.Reason)
	require.Len(t, got.Status.Gateways, 1)
	failure := apimeta.FindStatusCondition(got.Status.Gateways[0].Conditions, "Ready")
	require.NotNil(t, failure)
	require.Equal(t, "Gateway "+gatewayNamespace+"/"+gatewayName+": "+failure.Message, ready.Message)
	awaitModelPublished(t, c, healthy, provider)
}

// The API server, not a fake client, validates the names rendered for each
// model (RHOAIENG-100314).
func TestModelNamesAreRenderedPerModel(t *testing.T) {
	c := startControlPlane(t)

	// Given an existing Praxis tenant with a configured provider.
	const namespace = "model-names"
	maas := maasFixture{client: c}
	maas.existingPraxisTenant(t, namespace)
	awaitPraxisInstalled(t, c, namespace)
	provider := createProvider(t, c, namespace)

	// When a user adds a model whose name is longer than a label value, and
	// one whose name has a dot, so it is not a valid Service name.
	long := externalModel(strings.Repeat("m", 64), namespace,
		withModelName("long"),
		withProviderModel(provider.Name, "long"),
	)
	require.NoError(t, c.Create(t.Context(), long))
	model := externalModel("gpt-4.1", namespace,
		withModelName("gpt-4.1"),
		withProviderModel(provider.Name, "gpt-4.1"),
	)
	require.NoError(t, c.Create(t.Context(), model))

	// Then the dotted model is published, and only the long one fails.
	routeName := awaitModelPublished(t, c, model, provider)
	awaitModelFailed(t, c, long, "InvalidName")

	// When the user deletes both, their routing and workload are removed.
	require.NoError(t, c.Delete(t.Context(), long))
	require.NoError(t, c.Delete(t.Context(), model))
	awaitModelRemoved(t, c, long, "external-model-"+long.Name)
	awaitModelRemoved(t, c, model, routeName)
}

// The reasons and generations that maas-controller and portable tests read from
// ExternalModel status, top-level and per Gateway.
func TestExternalModelConditions(t *testing.T) {
	c := startControlPlane(t)

	// Given a Praxis tenant, and a namespace of no tenant, each with a provider.
	const namespace, team = "model-conditions", "team"
	maas := maasFixture{client: c}
	maas.existingPraxisTenant(t, namespace)
	awaitPraxisInstalled(t, c, namespace)
	createNamespace(t, c, team)
	teamProvider := createProvider(t, c, team)
	const extraProviders = 8 // with "provider" they exceed the 16 rules an HTTPRoute holds
	for i := range extraProviders {
		extra := &inferencev1alpha1.ExternalProvider{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("provider-%d", i), Namespace: team}, Spec: teamProvider.Spec}
		require.NoError(t, c.Create(t.Context(), extra))
	}
	provider := createProvider(t, c, namespace)
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		var actual inferencev1alpha1.ExternalProvider
		require.NoError(collect, c.Get(t.Context(), client.ObjectKeyFromObject(provider), &actual))
		requireCondition(collect, actual.Status.Conditions, "Ready", "Reconciled", provider.Generation)
	}, eventuallyTimeout, pollInterval, "the provider must be Ready for its generation")

	// When a model is attached to the tenant's Gateway, then it reports what it
	// waits for until it is served.
	served := externalModel("served", namespace, withModelName("chat"), withProviderModel(provider.Name, "chat"), withGatewayRef(gatewayName))
	require.NoError(t, c.Create(t.Context(), served))
	awaitModelReason(t, c, served, "AttachmentPending")
	require.NoError(t, markRouteAccepted(t.Context(), c, namespace, "external-model-"+served.Name))
	awaitModelReason(t, c, served, "ExtProcNotReady")
	awaitModelPublished(t, c, served, provider)

	for reason, breakModel := range map[string]externalModelOption{
		"APITranslationDisabled": func(m *inferencev1alpha1.ExternalModel) { m.Spec.ExternalProviderRefs[0].TargetModel = "other" },
		"GatewayNotManaged":      func(m *inferencev1alpha1.ExternalModel) { m.Spec.GatewayRefs[0].Name = "unmanaged" },
		"InvalidProviderRef":     func(m *inferencev1alpha1.ExternalModel) { withProviderModel(provider.Name, m.Name)(m) },
		"ModelNameConflict":      func(m *inferencev1alpha1.ExternalModel) { m.Namespace, m.Spec.ModelName = team, served.Spec.ModelName },
		"NoRoutes":               func(m *inferencev1alpha1.ExternalModel) { m.Spec.ExternalProviderRefs[0].Weight = new(0) },
		"ProviderNotReady":       func(m *inferencev1alpha1.ExternalModel) { m.Spec.ExternalProviderRefs[0].Ref.Name = "missing" },
		"RefNotPermitted":        func(m *inferencev1alpha1.ExternalModel) { m.Spec.ExternalProviderRefs[0].Ref.Namespace = team },
		"TenantNotResolved":      func(m *inferencev1alpha1.ExternalModel) { m.Namespace, m.Spec.GatewayRefs = team, nil },
		"TooManyProviders": func(m *inferencev1alpha1.ExternalModel) {
			m.Namespace = team
			for i := range extraProviders {
				withProviderModel(fmt.Sprintf("provider-%d", i), m.Name)(m)
			}
		},
	} {
		t.Run(reason, func(t *testing.T) {
			// When a user adds a model that cannot be served, then it says why.
			name := strings.ToLower(reason)
			model := externalModel(name, namespace, withProviderModel(provider.Name, name), withGatewayRef(gatewayName), breakModel)
			require.NoError(t, c.Create(t.Context(), model))
			awaitModelReason(t, c, model, reason)

			// When an edit leaves the outcome as it was, then the conditions
			// still move to the new generation.
			base := model.DeepCopy()
			model.Spec.ExternalProviderRefs[0].Path = "/v2/chat/completions"
			require.NoError(t, c.Patch(t.Context(), model, client.MergeFrom(base)))
			require.Greater(t, model.Generation, base.Generation)
			awaitModelReason(t, c, model, reason)
		})
	}

	// When the tenant terminates, then its own model and an attached one each
	// report it.
	guest := externalModel("guest", team, withProviderModel(provider.Name, "guest"), withGatewayRef(gatewayName))
	require.NoError(t, c.Create(t.Context(), guest))
	awaitModelReason(t, c, guest, "AttachmentPending")
	maas.terminatingTenant(t, namespace)
	awaitModelReason(t, c, served, "TenantNotReady")
	awaitModelReason(t, c, guest, "TenantNotSteady")

	// When the tenant selects IPP, then neither is served by Praxis.
	annotateTenantConfig(t, c, namespace, tenant.AnnotationPayloadProcessingType, tenant.PayloadProcessingBackendIPP)
	awaitModelReason(t, c, served, "TenantNotPraxis")
	awaitModelReason(t, c, guest, "TenantNotPraxis")

	// When a second tenant publishes the same Gateway, then the model's tenant
	// is ambiguous.
	maas.existingPraxisTenant(t, "second-tenant")
	awaitModelReason(t, c, guest, "AmbiguousTenant")
}
