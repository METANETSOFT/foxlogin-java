package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonValue;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationContext;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.annotation.JsonDeserialize;
import com.fasterxml.jackson.databind.deser.std.StdDeserializer;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The value of one label: a string ({@link Single}) or a list of strings ({@link Multiple}; a
 * label group with {@code selection: multiple} holds a list). In JSON it is a string or an array
 * of strings.
 *
 * <pre>{@code
 * LabelValue store = user.labels().get("store");
 * if (store instanceof LabelValue.Single one) {
 *     use(one.value());
 * }
 * boolean owner = user.labels().get("roles").contains("owner");
 * Map<String, LabelValue> labels = Map.of("store", LabelValue.of("kadikoy"), "roles", LabelValue.of(List.of("owner", "staff")));
 * }</pre>
 */
@JsonDeserialize(using = LabelValue.Deserializer.class)
public sealed interface LabelValue permits LabelValue.Single, LabelValue.Multiple {

    /** Every value: one element for a single value, the elements of a list. */
    List<String> values();

    /** The value when it is a single string; {@code null} for a list. */
    default String asString() {
        return this instanceof Single single ? single.value() : null;
    }

    /** Whether the label is a list of values. */
    default boolean isList() {
        return this instanceof Multiple;
    }

    /** Whether the label is {@code value} or its list has {@code value}. */
    default boolean contains(String value) {
        return values().contains(value);
    }

    /** A label with one value. */
    static LabelValue of(String value) {
        return new Single(value);
    }

    /** A label with a list of values; the list may be empty. */
    static LabelValue of(Collection<String> values) {
        return new Multiple(List.copyOf(values));
    }

    /**
     * Turns a map whose values are strings, collections of strings, string arrays or
     * {@code LabelValue}s into labels. {@code null} gives {@code null}.
     *
     * @throws IllegalArgumentException when a value is none of these
     */
    static Map<String, LabelValue> mapOf(Map<String, ?> labels) {
        if (labels == null) {
            return null;
        }
        Map<String, LabelValue> out = new LinkedHashMap<>();
        labels.forEach((key, value) -> out.put(key, from(key, value)));
        return out;
    }

    private static LabelValue from(String key, Object value) {
        if (value instanceof LabelValue label) {
            return label;
        }
        if (value instanceof String text) {
            return new Single(text);
        }
        Collection<?> items = value instanceof Collection<?> c ? c : value instanceof String[] a ? List.of(a) : null;
        if (items == null) {
            throw new IllegalArgumentException("Label " + key + ": a label is a string or a list of strings.");
        }
        List<String> values = new ArrayList<>(items.size());
        for (Object item : items) {
            if (!(item instanceof String text)) {
                throw new IllegalArgumentException("Label " + key + ": a label is a string or a list of strings.");
            }
            values.add(text);
        }
        return new Multiple(values);
    }

    /** A label with one value. */
    record Single(String value) implements LabelValue {
        public Single {
            if (value == null) {
                throw new IllegalArgumentException("A label value cannot be null.");
            }
        }

        @Override
        public List<String> values() {
            return List.of(value);
        }

        @JsonValue
        String json() {
            return value;
        }
    }

    /** A label with a list of values; the list may be empty. */
    record Multiple(List<String> values) implements LabelValue {
        public Multiple {
            values = List.copyOf(values);
        }

        @JsonValue
        List<String> json() {
            return values;
        }
    }

    /** Reads a JSON string or a JSON array of strings. */
    final class Deserializer extends StdDeserializer<LabelValue> {
        private static final long serialVersionUID = 1L;

        public Deserializer() {
            super(LabelValue.class);
        }

        @Override
        public LabelValue deserialize(JsonParser parser, DeserializationContext context) throws IOException {
            JsonNode node = parser.readValueAsTree();
            if (node.isTextual()) {
                return new Single(node.textValue());
            }
            if (node.isArray()) {
                List<String> values = new ArrayList<>(node.size());
                for (JsonNode item : node) {
                    if (!item.isTextual()) {
                        return context.reportInputMismatch(LabelValue.class, "A label is a string or a list of strings.");
                    }
                    values.add(item.textValue());
                }
                return new Multiple(values);
            }
            return context.reportInputMismatch(LabelValue.class, "A label is a string or a list of strings.");
        }
    }
}
