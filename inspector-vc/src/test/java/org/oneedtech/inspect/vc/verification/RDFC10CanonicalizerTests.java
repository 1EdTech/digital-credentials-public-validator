package org.oneedtech.inspect.vc.verification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.apicatalog.rdf.canon.RdfCanon;
import com.apicatalog.rdf.nquads.NQuadsReader;
import com.apicatalog.rdf.nquads.NQuadsWriter;
import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.json.JsonReader;
import jakarta.json.JsonValue;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Runs the W3C RDFC-1.0 test suite (src/test/resources/rdf-canon) through the work-limited canonicalizer. */
public class RDFC10CanonicalizerTests {
  private static final String SUITE = "rdf-canon/";

  @Test
  void evalTestsMatchTheExpectedOutputWithinTheWorkLimit() throws Exception {
    List<String> mismatched = new ArrayList<>();
    int evaluated = 0;
    for (JsonObject entry : entries("rdfc:RDFC10EvalTest")) {
      String expected = text(entry.getString("result"));
      if (!expected.equals(canonicalize(entry))) {
        mismatched.add(entry.getString("id"));
      }
      evaluated++;
    }
    assertEquals(64, evaluated);
    assertEquals(List.of(), mismatched);
  }

  @Test
  void poisonDatasetStopsAtTheWorkLimit() {
    List<JsonObject> negative = entries("rdfc:RDFC10NegativeEvalTest");
    assertEquals(1, negative.size());
    assertEquals("#test074c", negative.get(0).getString("id"));

    Throwable thrown = assertThrows(Throwable.class, () -> canonicalize(negative.get(0)));
    assertTrue(causedByWorkLimit(thrown), () -> "unexpected failure: " + thrown);
  }

  private static boolean causedByWorkLimit(Throwable thrown) {
    for (Throwable cause = thrown; cause != null; cause = cause.getCause()) {
      if (String.valueOf(cause.getMessage()).contains("exceeded the work limit")) {
        return true;
      }
    }
    return false;
  }

  private static String canonicalize(JsonObject entry) throws Exception {
    String algorithm = "SHA384".equals(entry.getString("hashAlgorithm", null)) ? "SHA-384" : "SHA-256";
    RdfCanon canon = RDFC10Canonicalizer.createLimited(algorithm);
    try (Reader reader = reader(entry.getString("action"))) {
      new NQuadsReader(reader).provide(canon);
    }
    StringWriter writer = new StringWriter();
    canon.provide(new NQuadsWriter(writer));
    return writer.toString();
  }

  private static List<JsonObject> entries(String type) {
    try (JsonReader json = Json.createReader(reader("manifest.jsonld"))) {
      List<JsonObject> entries = new ArrayList<>();
      for (JsonValue value : json.readObject().getJsonArray("entries")) {
        JsonObject entry = value.asJsonObject();
        if (type.equals(entry.getString("type"))) {
          entries.add(entry);
        }
      }
      return entries;
    }
  }

  private static String text(String path) throws Exception {
    try (InputStream in = stream(path)) {
      return new String(in.readAllBytes(), StandardCharsets.UTF_8);
    }
  }

  private static Reader reader(String path) {
    return new InputStreamReader(stream(path), StandardCharsets.UTF_8);
  }

  private static InputStream stream(String path) {
    InputStream in = RDFC10CanonicalizerTests.class.getClassLoader().getResourceAsStream(SUITE + path);
    if (in == null) {
      throw new IllegalStateException("missing test resource " + SUITE + path);
    }
    return in;
  }
}
