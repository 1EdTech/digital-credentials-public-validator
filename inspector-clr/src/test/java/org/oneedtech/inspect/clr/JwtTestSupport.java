package org.oneedtech.inspect.clr;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;

import org.oneedtech.inspect.test.Sample;
import org.oneedtech.inspect.util.resource.Resource;
import org.oneedtech.inspect.util.resource.ResourceType;
import org.oneedtech.inspect.util.resource.StringResource;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.google.common.io.CharSource;

/**
 * Signs CLRs (and endorsements) as RS256 JWTs while the tests run, with a generated key that is
 * published in the jwk header.
 */
final class JwtTestSupport {

	/** Where the credential is in the JWT payload. */
	enum PayloadShape { VC_CLAIM, WHOLE_PAYLOAD }

	private static final ObjectMapper MAPPER = new ObjectMapper();
	private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
	private static final KeyPair KEY_PAIR = generateKeyPair();

	private JwtTestSupport() {}

	/** The simple JSON CLR sample without its own proof, and with its nested badge as a compact JWS string. */
	static ObjectNode unsignedClr() throws Exception {
		return unsignedClrNesting(sign(unsignedBadge(), PayloadShape.WHOLE_PAYLOAD));
	}

	/** An unsigned CLR that nests these strings, in an array. */
	static ObjectNode unsignedClrNesting(String... nested) throws Exception {
		ObjectNode clr = unsignedClrWithBadgeObject();
		ArrayNode credentials = ((ObjectNode) clr.get("credentialSubject")).putArray("verifiableCredential");
		for (String credential : nested) {
			credentials.add(credential);
		}
		return clr;
	}

	/** The simple JSON CLR sample without its own proof. Its nested badge is an object with an embedded proof. */
	static ObjectNode unsignedClrWithBadgeObject() throws Exception {
		return withoutProof(Samples.CLR20.JSON.SIMPLE_JSON);
	}

	/** Like unsignedClrWithBadgeObject, but both the CLR and its nested badge are VC 1.1. */
	static ObjectNode unsignedVc11ClrWithBadgeObject() throws Exception {
		return withoutProof(Samples.CLR20.JSON.SIMPLE_V1_JSON);
	}

	private static ObjectNode withoutProof(Sample sample) throws Exception {
		ObjectNode credential = (ObjectNode) MAPPER.readTree(sample.asFileResource().asByteSource().read());
		credential.remove("proof");
		return credential;
	}

	static ObjectNode unsignedBadge() throws Exception {
		ObjectNode badge = nestedBadge(unsignedClrWithBadgeObject());
		badge.remove("proof");
		return badge;
	}

	static ObjectNode nestedBadge(ObjectNode clr) {
		return (ObjectNode) clr.at("/credentialSubject/verifiableCredential/0");
	}

	static ObjectNode unsignedEndorsement() {
		ObjectNode endorsement = MAPPER.createObjectNode();
		endorsement.putArray("@context")
				.add("https://www.w3.org/ns/credentials/v2")
				.add("https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json");
		endorsement.put("id", "http://example.edu/endorsementcredentials/3732");
		endorsement.putArray("type").add("VerifiableCredential").add("EndorsementCredential");
		endorsement.put("name", "SDE endorsement");
		endorsement.putObject("issuer")
				.put("id", "https://example.edu/issuers/565049")
				.put("name", "Example University")
				.putArray("type").add("Profile");
		endorsement.put("validFrom", "2010-01-01T00:00:00Z");
		endorsement.putObject("credentialSubject")
				.put("id", "https://example.edu/issuers/565049")
				.put("endorsementComment", "Example University is in good standing")
				.putArray("type").add("EndorsementSubject");
		return endorsement;
	}

	/** An endorsement with a valid embedded proof. */
	static ObjectNode endorsementWithProof() throws Exception {
		return (ObjectNode) MAPPER.readTree(
				Samples.CLR20.JSON.ENDORSEMENT_VALID.asFileResource().asByteSource().read());
	}

	/** Turns this VC 2.0 credential into a VC 1.1 one. Credentials nested in it are left as they are. */
	static ObjectNode asVc11(ObjectNode credential) {
		((ArrayNode) credential.get("@context")).set(0, "https://www.w3.org/2018/credentials/v1");
		credential.set("issuanceDate", credential.remove("validFrom"));
		if (credential.has("validUntil")) {
			credential.set("expirationDate", credential.remove("validUntil"));
		}
		return credential;
	}

	static Resource asResource(String jwt) {
		return new StringResource(CharSource.wrap(jwt), "clr.jwt", ResourceType.JWT);
	}

	static String sign(ObjectNode credential, PayloadShape shape) throws Exception {
		ObjectNode payload = shape == PayloadShape.VC_CLAIM
				? MAPPER.createObjectNode().set("vc", credential)
				: credential;

		RSAPublicKey publicKey = (RSAPublicKey) KEY_PAIR.getPublic();
		ObjectNode header = MAPPER.createObjectNode().put("alg", "RS256").put("typ", "JWT");
		header.putObject("jwk")
				.put("kty", "RSA")
				.put("n", ENCODER.encodeToString(publicKey.getModulus().toByteArray()))
				.put("e", ENCODER.encodeToString(publicKey.getPublicExponent().toByteArray()));

		String signed = encode(header) + "." + encode(payload);
		Signature signature = Signature.getInstance("SHA256withRSA");
		signature.initSign(KEY_PAIR.getPrivate());
		signature.update(signed.getBytes(UTF_8));
		return signed + "." + ENCODER.encodeToString(signature.sign());
	}

	/** A JWT whose signature was made for another one. */
	static String withSignatureOf(String jwt, String other) {
		return jwt.substring(0, jwt.lastIndexOf('.')) + other.substring(other.lastIndexOf('.'));
	}

	private static String encode(ObjectNode node) {
		return ENCODER.encodeToString(node.toString().getBytes(UTF_8));
	}

	private static KeyPair generateKeyPair() {
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
			generator.initialize(2048);
			return generator.generateKeyPair();
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException(e);
		}
	}
}
