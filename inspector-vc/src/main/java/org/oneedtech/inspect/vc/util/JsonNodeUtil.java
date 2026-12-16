package org.oneedtech.inspect.vc.util;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.StreamSupport;

import org.oneedtech.inspect.core.probe.json.JsonPathEvaluator;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;

/**
 * Json node utilities.
 * @author mgylling
 */
public class JsonNodeUtil {

	public static List<JsonNode> asNodeList(JsonNode root, String jsonPath, JsonPathEvaluator evaluator) {
		List<JsonNode> list = new ArrayList<>();
		ArrayNode array = evaluator.eval(jsonPath, root);
		for(JsonNode node : array) {
			if(!(node instanceof ArrayNode)) {
				list.add(node);
			} else {
				ArrayNode values = (ArrayNode) node;
				for(JsonNode value : values) {
					list.add(value);
				}
			}
		}
		return list;
	}

	/**
	 * Find the values of a field at any depth, like the JsonPath {@code $..fieldName} does, and where they are.
	 * If the field holds an array, each of its elements is a value.
	 * @return the values by their own JsonPath, such as {@code $.credentialSubject.achievement.endorsement[1]}
	 */
	public static Map<String, JsonNode> findValuesByPath(JsonNode root, String fieldName) {
		Map<String, JsonNode> found = new LinkedHashMap<>();
		collectValues(root, "$", fieldName, found);
		return found;
	}

	private static void collectValues(JsonNode node, String path, String fieldName, Map<String, JsonNode> found) {
		if(node.isArray()) {
			for(int i = 0; i < node.size(); i++) {
				collectValues(node.get(i), path + "[" + i + "]", fieldName, found);
			}
			return;
		}
		node.fields().forEachRemaining(field -> {
			JsonNode value = field.getValue();
			String valuePath = path + asPathSegment(field.getKey());
			if(field.getKey().equals(fieldName)) {
				if(value.isArray()) {
					for(int i = 0; i < value.size(); i++) {
						found.put(valuePath + "[" + i + "]", value.get(i));
					}
				} else {
					found.put(valuePath, value);
				}
			}
			collectValues(value, valuePath, fieldName, found);
		});
	}

	private static String asPathSegment(String fieldName) {
		return fieldName.matches("\\w+")
				? "." + fieldName
				: "['" + fieldName.replace("\\", "\\\\").replace("'", "\\'") + "']";
	}

	public static List<String> asStringList(JsonNode node) {
		if(!(node instanceof ArrayNode)) {
			if (node.isObject()) {
				return List.of();
			}
			return List.of(node.asText());
		} else {
			ArrayNode arrayNode = (ArrayNode)node;
			return StreamSupport
					.stream(arrayNode.spliterator(), false)
					.map(n->n.asText().strip())
					.collect(Collectors.toList());
		}
	}

	public static List<JsonNode> asNodeList(JsonNode node) {
		if(node == null) return null;
		if(!(node instanceof ArrayNode)) {
			return List.of(node);
		} else {
			ArrayNode arrayNode = (ArrayNode)node;
			return StreamSupport
					.stream(arrayNode.spliterator(), false)
					.collect(Collectors.toList());
		}
	}

	public static boolean isNotEmpty(JsonNode node) {
		return node != null && !node.isNull() && !node.isEmpty();
	}

	public static boolean isEmpty(JsonNode node) {
		return node == null || node.isNull() || node.isEmpty();
	}
}
