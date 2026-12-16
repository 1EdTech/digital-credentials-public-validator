package org.oneedtech.inspect.vc.payload;

import static com.apicatalog.jsonld.StringUtils.isBlank;

import java.net.URI;
import java.util.Base64;
import java.util.Base64.Decoder;
import java.util.List;

import org.oneedtech.inspect.core.probe.RunContext;
import org.oneedtech.inspect.core.probe.RunContext.Key;
import org.oneedtech.inspect.util.resource.Resource;
import org.oneedtech.inspect.util.resource.ResourceType;
import org.oneedtech.inspect.vc.Credential;
import org.oneedtech.inspect.vc.resource.UriResourceFactory;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.base.Splitter;

/**
 * Abstract base for extracting Credential instances from payloads.
 * @author mgylling
 */
public abstract class PayloadParser {

	public abstract boolean supports(ResourceType type);

	public abstract Credential parse(Resource source, RunContext ctx) throws Exception;

	@SuppressWarnings("rawtypes")
	public static Credential.Builder getBuilder(RunContext context) {
		return ((Credential.Builder) context.get(RunContext.Key.GENERATED_OBJECT_BUILDER));
	}

	protected static JsonNode fromString(String json, RunContext context) throws Exception {
		return ((ObjectMapper)context.get(RunContext.Key.JACKSON_OBJECTMAPPER)).readTree(json);
	}

	/**
	 * Decode as per https://www.imsglobal.org/spec/ob/v3p0/#jwt-proof
	 * @return The decoded credential
	 * @throws IllegalArgumentException if it is not a JWT, or has no credential in the expected place
	 */
	public static JsonNode fromJwt(String jwt, RunContext context) throws Exception {
		List<String> parts = Splitter.on('.').splitToList(jwt);
		if(parts.size() != 3) throw new IllegalArgumentException("invalid jwt: it must have three parts separated by periods");

		final Decoder decoder = Base64.getUrlDecoder();
		/*
		 * For this step we are only deserializing the stored badge out of the payload.
		 * The entire jwt is stored separately for signature verification later.
		 */
		JsonNode outerPayload;
		try {
			outerPayload = fromString(new String(decoder.decode(parts.get(1))), context);
		} catch (IllegalArgumentException | JsonProcessingException e) {
			throw new IllegalArgumentException("invalid jwt: its payload is not base64url-encoded JSON", e);
		}

		//Fetch the credential node from the object
		String nodeName = (String) context.get(Key.JWT_CREDENTIAL_NODE_NAME);
		if (isBlank(nodeName)) {
			return outerPayload;
		}
		JsonNode vcNode = outerPayload.get(nodeName);
		if (vcNode != null) {
			if (!isCredential(vcNode)) {
				throw new IllegalArgumentException("The `" + nodeName + "` claim of the JWT payload is not a credential: it has no @context");
			}
			return vcNode;
		}
		//an unset option means that the whole payload is not allowed
		if (!Boolean.TRUE.equals(context.get(Key.JWT_CREDENTIAL_ALLOW_WHOLE_PAYLOAD))) {
			throw new IllegalArgumentException("JWT payload has no `" + nodeName + "` claim");
		}
		if (!isCredential(outerPayload)) {
			throw new IllegalArgumentException("JWT payload has no `" + nodeName + "` claim and is not a credential itself: it has no @context");
		}
		return outerPayload;
	}

	private static boolean isCredential(JsonNode node) {
		return node.hasNonNull("@context");
	}

	/**
	 * Parses a JSON payload from the specified URI and returns it as a {@link JsonNode}.
	 *
	 * <p>This method creates a {@link Resource} of type JSON from the given URI,
	 * uses a {@link PayloadParserFactory} to obtain a parser, and parses the resource
	 * within the provided {@link RunContext}. The resulting {@link Credential} object
	 * is then used to retrieve the JSON representation.</p>
	 *
	 * @param uri the URI pointing to the JSON resource to be parsed
	 * @param context the execution context for the parsing operation
	 * @return the parsed JSON payload as a {@link JsonNode}
	 * @throws Exception if an error occurs during parsing or resource retrieval
	 */
	protected static JsonNode fromUri(URI uri, RunContext context) throws Exception {
		UriResourceFactory uriResourceFactory = (UriResourceFactory) context.get(Key.URI_RESOURCE_FACTORY);
		Resource res = uriResourceFactory.of(uri);
		Credential crd = PayloadParserFactory.of(res).parse(res, context);
		return crd.getJson();
	}

}
