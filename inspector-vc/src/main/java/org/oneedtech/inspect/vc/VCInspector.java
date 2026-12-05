package org.oneedtech.inspect.vc;

import static java.lang.Boolean.TRUE;
import static java.util.stream.Collectors.toList;
import static org.oneedtech.inspect.vc.util.JsonNodeUtil.asStringList;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Spliterators;
import java.util.stream.Collectors;
import java.util.stream.StreamSupport;

import org.oneedtech.inspect.core.Inspector;
import org.oneedtech.inspect.core.probe.Outcome;
import org.oneedtech.inspect.core.probe.Probe;
import org.oneedtech.inspect.core.probe.RunContext;
import org.oneedtech.inspect.core.report.Report;
import org.oneedtech.inspect.core.report.ReportItems;
import org.oneedtech.inspect.util.code.Tuple;
import org.oneedtech.inspect.vc.jsonld.probe.ExtensionProbe;
import org.oneedtech.inspect.vc.resource.DefaultJsonLDUriResourceFactory;
import org.oneedtech.inspect.vc.resource.UriResourceFactory;
import org.oneedtech.inspect.vc.util.CachingDocumentLoader;
import org.oneedtech.inspect.vc.util.JsonNodeUtil;
import org.oneedtech.inspect.vc.util.RemoteFetcher;

import com.apicatalog.jsonld.loader.DocumentLoader;
import com.fasterxml.jackson.databind.JsonNode;

/**
 * Abstract base for verifiable credentials inspectors/verifiers.
 * @author mgylling
 */
public abstract class VCInspector extends Inspector {

	protected <B extends VCInspector.Builder<?>> VCInspector(B builder) {
		super(builder);
	}

	protected Report abort(RunContext ctx, List<ReportItems> accumulator, int probeCount) {
		return new Report(ctx, new ReportItems(accumulator), probeCount);
	}

	protected boolean broken(List<ReportItems> accumulator) {
		return broken(accumulator, false);
	}

	protected boolean broken(List<ReportItems> accumulator, boolean force) {
		if(!force && getBehavior(Inspector.Behavior.VALIDATOR_FAIL_FAST) == Boolean.FALSE) {
			return false;
		}
		for(ReportItems items : accumulator) {
			if(items.contains(Outcome.FATAL, Outcome.EXCEPTION)) return true;
		}
		return false;
	}

	/**
	 * If the AchievementCredential or EndorsementCredential has a “refreshService” property and the type of the
	 * RefreshService object is “1EdTechCredentialRefresh”, you should fetch the refreshed credential from the URL
	 * provided, then start the verification process over using the response as input. If the request fails,
	 * the credential is invalid.
	 */
	protected Optional<String> checkRefreshService(VerifiableCredential crd, RunContext ctx) {
		JsonNode refreshServiceNode = crd.getJson().get("refreshService");
		if(refreshServiceNode != null) {
			JsonNode serviceTypeNode = refreshServiceNode.get("type");
			if(serviceTypeNode != null && serviceTypeNode.asText().equals("1EdTechCredentialRefresh")) {
				JsonNode serviceURINode = refreshServiceNode.get("id");
				if(serviceURINode != null) {
					return Optional.of(serviceURINode.asText());
				}
			}
		}
		return Optional.empty();
	}

	/**
	 * Creates a caching document loader for loading json resources
	 * @return document loader for loading json resources
	 */
	protected DocumentLoader getDocumentLoader() {
		return new CachingDocumentLoader();
	}

	protected UriResourceFactory getUriResourceFactory(DocumentLoader documentLoader) {
		return new DefaultJsonLDUriResourceFactory();
	}

	protected List<Tuple<ExtensionProbe, JsonNode>> getExtensionProbes(JsonNode node, String entryPath) {
		List<Tuple<ExtensionProbe, JsonNode>> probes = new ArrayList<>();
		if (!node.isObject()) {
			return probes;
		}

		if (node.has("type")) {
			List<String> types = asStringList(node.get("type"));

			// only validate extension types
			if (types.contains("Extension")) {
				List<String> typesToTest = types.stream().filter(type -> !type.equals("Extension")).collect(toList());
				// add an extension Probe
				probes.add(new Tuple<ExtensionProbe,JsonNode>(new ExtensionProbe(entryPath, typesToTest), node));
			}
		}


		probes.addAll(StreamSupport
			.stream(Spliterators.spliteratorUnknownSize(node.fields(), 0), false)
			.filter(e -> !e.getKey().equals("id") && !e.getKey().equals("type"))
			.flatMap(entry -> {
				if (entry.getValue().isArray()) {
					// recursive call
					List<JsonNode> childNodes = JsonNodeUtil.asNodeList(entry.getValue());
					List<Tuple<ExtensionProbe, JsonNode>> subProbes = new ArrayList<>();
					for (int i = 0; i < childNodes.size(); i++) {
						JsonNode childNode = childNodes.get(i);
						subProbes.addAll(getExtensionProbes(childNode, entryPath + "." + entry.getKey() + "[" + i + "]"));
					}
					return subProbes.stream();
				} else {
					return getExtensionProbes(entry.getValue(), entryPath + "." + entry.getKey()).stream();
				}
			})
			.collect(Collectors.toList())
		);
		return probes;
	}

    protected static final String REFRESHED = "is.refreshed.credential";

	public abstract static class Builder<B extends VCInspector.Builder<B>> extends Inspector.Builder<B> {
		final List<Probe<VerifiableCredential>> probes;

		public Builder() {
			super();
			this.probes = new ArrayList<>();
			// default to fail fast on json schema validation errors
			this.set(Inspector.Behavior.JsonSchema.VALIDATOR_FAIL_FAST, TRUE);
		}

		public VCInspector.Builder<B> add(Probe<VerifiableCredential> probe) {
			probes.add(probe);
			return this;
		}

		public List<Probe<VerifiableCredential>> getProbes() {
			return probes;
		}
	}

	public static class InjectionKeys {
   		public static final String VNF_CONFIG = "VNF_CONFIG";
		public static final String VNF_REGISTRY = "VNF_REGISTRY";
		public static final String VNF_RPC_URL = "VNF_RPC_URL";
		public static final String VNF_RPC_OAUTH_ENDPOINT = "VNF_RPC_OAUTH_ENDPOINT";
		public static final String VNF_RPC_OAUTH_CLIENT_ID = "VNF_RPC_OAUTH_CLIENT_ID";
		public static final String VNF_RPC_OAUTH_CLIENT_SECRET = "VNF_RPC_OAUTH_CLIENT_SECRET";
		public static final String VNF_PRIVATE_KEY = "VNF_PRIVATE_KEY";
		public static final String VNF_CONTACT_ADDRESS = "VNF_CONTACT_ADDRESS";
		public static final String VNF_BURNER_DID = "VNF_BURNER_DID";
		/** A {@link RemoteFetcher} for documents referenced by the credential. */
		public static final String REMOTE_FETCHER = "REMOTE_FETCHER";
		/** An {@link org.apache.http.client.HttpClient} for requests to the universal DID resolver. */
		public static final String DID_RESOLUTION_HTTP_CLIENT = "DID_RESOLUTION_HTTP_CLIENT";
	}

	/**
	 * @return the injected {@link InjectionKeys#REMOTE_FETCHER}, or {@code null}
	 */
	protected RemoteFetcher remoteFetcher() {
		return getInjectedObject(InjectionKeys.REMOTE_FETCHER);
	}

	/**
	 * Passes the {@link InjectionKeys#REMOTE_FETCHER} and {@link InjectionKeys#DID_RESOLUTION_HTTP_CLIENT}
	 * injected into {@code parent}, if any, to a sub-inspector builder.
	 */
	public static <B extends Inspector.Builder<B>> B inheritRemoteAccess(Inspector parent, B builder) {
		for (String key : List.of(InjectionKeys.REMOTE_FETCHER, InjectionKeys.DID_RESOLUTION_HTTP_CLIENT)) {
			Object value = parent.getInjectedObject(key);
			if (value != null) {
				builder.inject(key, value);
			}
		}
		return builder;
	}
}