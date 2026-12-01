package org.oneedtech.inspect.vc;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

import org.apache.http.HttpHost;
import org.apache.http.HttpRequest;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.conn.ClientConnectionManager;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.params.HttpParams;
import org.apache.http.protocol.HttpContext;
import org.junit.jupiter.api.Test;
import org.oneedtech.inspect.core.Inspector.Behavior;
import org.oneedtech.inspect.util.json.ObjectMapperCache;
import org.oneedtech.inspect.util.resource.Resource;
import org.oneedtech.inspect.util.resource.ResourceType;
import org.oneedtech.inspect.util.resource.StringResource;
import org.oneedtech.inspect.vc.util.RemoteFetcher;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.google.common.io.CharSource;

/**
 * Checks that every remote document an OB 3.0 inspection reads goes through the injected
 * {@link RemoteFetcher}, including reads made by sub-inspectors.
 */
public class RemoteFetcherInjectionTests {
	private static final ObjectMapper MAPPER = ObjectMapperCache.get(ObjectMapperCache.Config.DEFAULT);

	private final RecordingFetcher fetcher = new RecordingFetcher();

	@Test
	void jsonLdContext() throws Exception {
		ObjectNode credential = simpleCredential();
		credential.remove("proof");
		((ArrayNode) credential.get("@context")).add("https://fetcher.example/contexts/jsonld-context");

		inspect(credential);

		assertFetched("https://fetcher.example/contexts/jsonld-context");
	}

	@Test
	void httpVerificationMethod() throws Exception {
		ObjectNode credential = simpleCredential();
		proof(credential).put("verificationMethod", "https://fetcher.example/keys/http-method");

		inspect(credential);

		assertFetched("https://fetcher.example/keys/http-method");
	}

	@Test
	void didWebVerificationMethod() throws Exception {
		ObjectNode credential = simpleCredential();
		proof(credential).put("verificationMethod", "did:web:did-web.fetcher.example#key-1");

		inspect(credential);

		assertFetched("https://did-web.fetcher.example/.well-known/did.json");
	}

	@Test
	void credentialSchema() throws Exception {
		ObjectNode credential = simpleCredential();
		credential.putArray("credentialSchema").addObject()
				.put("id", "https://fetcher.example/schemas/credential-schema.json")
				.put("type", "1EdTechJsonSchemaValidator2019");

		inspect(credential);

		assertFetched("https://fetcher.example/schemas/credential-schema.json");
	}

	@Test
	void remoteRefInCredentialSchema() throws Exception {
		fetcher.respond("https://fetcher.example/schemas/with-ref.json",
				"{\"$schema\": \"http://json-schema.org/draft-07/schema#\","
						+ " \"$id\": \"https://fetcher.example/schemas/with-ref.json\","
						+ " \"$ref\": \"https://fetcher.example/schemas/referenced.json\"}",
				"application/schema+json");
		ObjectNode credential = simpleCredential();
		credential.putArray("credentialSchema").addObject()
				.put("id", "https://fetcher.example/schemas/with-ref.json")
				.put("type", "1EdTechJsonSchemaValidator2019");

		inspect(credential);

		assertFetched("https://fetcher.example/schemas/with-ref.json");
		assertFetched("https://fetcher.example/schemas/referenced.json");
	}

	@Test
	void refreshService() throws Exception {
		ObjectNode credential = simpleCredential();
		credential.putObject("refreshService")
				.put("id", "https://fetcher.example/refresh")
				.put("type", "1EdTechCredentialRefresh");

		inspect(credential);

		assertFetched("https://fetcher.example/refresh");
	}

	@Test
	void issuerUrl() throws Exception {
		ObjectNode credential = simpleCredential();
		((ObjectNode) credential.get("issuer")).put("url", "https://fetcher.example/issuer-home");

		inspect(credential);

		assertFetched("https://fetcher.example/issuer-home");
	}

	@Test
	void revocationList() throws Exception {
		ObjectNode credential = simpleCredential();
		credential.putObject("credentialStatus")
				.put("id", "https://fetcher.example/revocations")
				.put("type", "1EdTechRevocationList");

		inspect(credential);

		assertFetched("https://fetcher.example/revocations");
	}

	@Test
	void bitstringStatusListAndItsSubInspection() throws Exception {
		ObjectNode statusList = (ObjectNode) MAPPER.readTree(resource("ob30/bit-string-list/testlist"));
		((ArrayNode) statusList.get("@context")).add("https://fetcher.example/contexts/status-list-context");
		fetcher.respond("https://fetcher.example/status/1", MAPPER.writeValueAsString(statusList));
		ObjectNode credential = simpleCredential();
		credential.putObject("credentialStatus")
				.put("id", "https://fetcher.example/status/1#0")
				.put("type", "BitstringStatusListEntry")
				.put("statusPurpose", "revocation")
				.put("statusListIndex", "0")
				.put("statusListCredential", "https://fetcher.example/status/1");

		inspect(credential);

		assertFetched("https://fetcher.example/status/1");
		assertFetched("https://fetcher.example/contexts/status-list-context");
	}

	@Test
	void jwtKeyUrl() throws Exception {
		ObjectNode payload = simpleCredential();
		payload.remove("proof");
		inspector().run(new StringResource(CharSource.wrap(jwt("https://fetcher.example/jwks/key-1", payload)),
				"credential.jwt", ResourceType.JWT));

		assertFetched("https://fetcher.example/jwks/key-1");
	}

	@Test
	void jwtDidKid() throws Exception {
		ObjectNode payload = simpleCredential();
		payload.remove("proof");

		inspector().run(new StringResource(CharSource.wrap(jwt("did:web:kid.fetcher.example#key-1", payload)),
				"credential.jwt", ResourceType.JWT));

		assertFetched("https://kid.fetcher.example/.well-known/did.json");
	}

	@Test
	void jwtKidAsHintInStatusList() throws Exception {
		ObjectNode statusList = (ObjectNode) MAPPER.readTree(resource("ob30/bit-string-list/testlist"));
		statusList.remove("proof");
		statusList.put("issuer", "did:web:hint.fetcher.example");
		fetcher.respond("https://fetcher.example/status/jwt", jwt("key-1", statusList),
				ResourceType.VC_JWT.getMimeType().toString());
		ObjectNode credential = simpleCredential();
		credential.putObject("credentialStatus")
				.put("id", "https://fetcher.example/status/jwt#0")
				.put("type", "BitstringStatusListEntry")
				.put("statusPurpose", "revocation")
				.put("statusListIndex", "0")
				.put("statusListCredential", "https://fetcher.example/status/jwt");

		inspect(credential);

		assertFetched("https://hint.fetcher.example/.well-known/did.json");
	}

	@Test
	void embeddedEndorsement() throws Exception {
		ObjectNode credential = simpleCredential();
		ObjectNode endorsement = (ObjectNode) MAPPER.readTree(resource("ob30/endorsement-valid.json"));
		endorsement.putObject("refreshService")
				.put("id", "https://fetcher.example/endorsement-refresh")
				.put("type", "1EdTechCredentialRefresh");
		((ObjectNode) credential.get("credentialSubject").get("achievement")).putArray("endorsement").add(endorsement);

		inspect(credential);

		assertFetched("https://fetcher.example/endorsement-refresh");
	}

	@Test
	void standaloneEndorsement() throws Exception {
		ObjectNode endorsement = (ObjectNode) MAPPER.readTree(resource("ob30/endorsement-valid.json"));
		endorsement.putObject("refreshService")
				.put("id", "https://fetcher.example/standalone-endorsement-refresh")
				.put("type", "1EdTechCredentialRefresh");

		new EndorsementInspector.Builder()
				.set(Behavior.VALIDATOR_FAIL_FAST, false)
				.inject(VCInspector.InjectionKeys.REMOTE_FETCHER, fetcher)
				.build()
				.run(asResource(endorsement));

		assertFetched("https://fetcher.example/standalone-endorsement-refresh");
	}

	@Test
	void statusListInspectorDefaultResolverUsesTheInjectedHttpClient() throws Exception {
		RecordingHttpClient httpClient = new RecordingHttpClient();
		ObjectNode statusList = (ObjectNode) MAPPER.readTree(resource("ob30/bit-string-list/testlist"));
		proof(statusList).put("verificationMethod", "did:example:status-list#key-1");

		new BitstringStatusListCredentialInspector.Builder()
				.set(Behavior.VALIDATOR_FAIL_FAST, false)
				.inject(VCInspector.InjectionKeys.DID_RESOLUTION_HTTP_CLIENT, httpClient)
				.build()
				.run(asResource(statusList));

		assertRequested(httpClient, "did:example:status-list");
	}

	@Test
	void universalResolverUsesTheInjectedHttpClient() throws Exception {
		RecordingHttpClient httpClient = new RecordingHttpClient();
		ObjectNode credential = simpleCredential();
		proof(credential).put("verificationMethod", "did:example:fetcher#key-1");

		new OB30Inspector.Builder()
				.set(Behavior.VALIDATOR_FAIL_FAST, false)
				.inject(VCInspector.InjectionKeys.DID_RESOLUTION_HTTP_CLIENT, httpClient)
				.build()
				.run(asResource(credential));

		assertRequested(httpClient, "did:example:fetcher");
	}

	private void inspect(ObjectNode credential) throws Exception {
		inspector().run(asResource(credential));
	}

	private OB30Inspector inspector() {
		return new OB30Inspector.Builder()
				.set(Behavior.VALIDATOR_FAIL_FAST, false)
				.inject(VCInspector.InjectionKeys.REMOTE_FETCHER, fetcher)
				.build();
	}

	private static void assertRequested(RecordingHttpClient httpClient, String did) {
		assertTrue(httpClient.requested.stream()
				.anyMatch(uri -> URLDecoder.decode(uri, StandardCharsets.UTF_8).contains(did)),
				() -> "requested: " + httpClient.requested);
	}

	private void assertFetched(String uri) {
		assertTrue(fetcher.requested.contains(uri), () -> uri + " not in " + fetcher.requested);
	}

	private static Resource asResource(ObjectNode credential) throws IOException {
		return new StringResource(CharSource.wrap(MAPPER.writeValueAsString(credential)), "credential.json",
				ResourceType.JSON);
	}

	private static ObjectNode simpleCredential() throws IOException {
		return (ObjectNode) MAPPER.readTree(resource("ob30/simple.json"));
	}

	private static ObjectNode proof(ObjectNode credential) {
		return (ObjectNode) credential.get("proof").get(0);
	}

	private static String resource(String path) throws IOException {
		try (InputStream in = RemoteFetcherInjectionTests.class.getClassLoader().getResourceAsStream(path)) {
			return new String(in.readAllBytes(), StandardCharsets.UTF_8);
		}
	}

	private static String jwt(String kid, ObjectNode payload) throws IOException {
		ObjectNode header = MAPPER.createObjectNode().put("alg", "RS256").put("kid", kid);
		return base64Url(MAPPER.writeValueAsString(header)) + "." + base64Url(MAPPER.writeValueAsString(payload)) + "."
				+ base64Url("signature");
	}

	private static String base64Url(String text) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(text.getBytes(StandardCharsets.UTF_8));
	}

	/** Records every request; answers from {@link #respond} or with 404. */
	private static final class RecordingFetcher implements RemoteFetcher {
		final List<String> requested = new CopyOnWriteArrayList<>();
		private final Map<String, String[]> responses = new ConcurrentHashMap<>();

		void respond(String uri, String body) {
			respond(uri, body, "application/json");
		}

		void respond(String uri, String body, String contentType) {
			responses.put(uri, new String[] { body, contentType });
		}

		@Override
		public Response fetch(URI uri, Map<String, String> headers) {
			requested.add(uri.toString());
			String[] response = responses.get(uri.toString());
			return response == null
					? new Response(404, null, new ByteArrayInputStream(new byte[0]))
					: new Response(200, response[1], new ByteArrayInputStream(response[0].getBytes(StandardCharsets.UTF_8)));
		}
	}

	/** Records every request URI and fails it. */
	@SuppressWarnings("deprecation")
	private static final class RecordingHttpClient extends CloseableHttpClient {
		final List<String> requested = new CopyOnWriteArrayList<>();

		@Override
		protected CloseableHttpResponse doExecute(HttpHost target, HttpRequest request, HttpContext context)
				throws IOException {
			requested.add(request.getRequestLine().getUri());
			throw new IOException("no network in this test");
		}

		@Override
		public void close() {
		}

		@Override
		public HttpParams getParams() {
			throw new UnsupportedOperationException();
		}

		@Override
		public ClientConnectionManager getConnectionManager() {
			throw new UnsupportedOperationException();
		}
	}
}
