package org.oneedtech.inspect.vc.resource;

import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.oneedtech.inspect.util.resource.MimeType;
import org.oneedtech.inspect.util.resource.ResourceType;
import org.oneedtech.inspect.util.resource.UriResource;
import org.oneedtech.inspect.util.resource.detect.TypeDetector;
import org.oneedtech.inspect.vc.util.RemoteFetchLimits;

import com.google.common.io.ByteSource;

/**
 * A {@link UriResource} whose every fetch ({@link #asByteSource()}, {@link #exists()}, {@link #getType()})
 * goes through {@link RemoteFetchLimits}, so within one inspection the URI is fetched once. Use it for URIs taken from a credential being inspected.
 */
public class BoundedUriResource extends UriResource {
	private static final Logger log = LogManager.getLogger();

	public BoundedUriResource(URI uri) {
		this(uri, null, Collections.emptyList());
	}

	public BoundedUriResource(URI uri, ResourceType type, List<ResourceType> acceptedResourceTypes) {
		super(uri, type, acceptedResourceTypes);
	}

	@Override
	public ByteSource asByteSource() {
		return new ByteSource() {
			@Override
			public InputStream openStream() throws IOException {
				return fetched().openStream();
			}
		};
	}

	@Override
	public boolean exists() {
		try {
			return fetched().status() != HttpURLConnection.HTTP_NOT_FOUND;
		} catch (RemoteFetchLimits.LimitExceeded e) {
			return e.status() != RemoteFetchLimits.NO_RESPONSE && e.status() != HttpURLConnection.HTTP_NOT_FOUND;
		} catch (Exception e) {
			return false;
		}
	}

	@Override
	public ResourceType getType() {
		if (type != null && !type.equals(ResourceType.UNKNOWN)) {
			return type;
		}
		try {
			String contentType = contentType();
			if (contentType != null && acceptedResourceTypes != null) {
				MimeType contentMimeType = new MimeType(contentType);
				Optional<ResourceType> accepted = acceptedResourceTypes.stream()
						.filter(t -> t.getMimeType().equals(contentMimeType)).findFirst();
				if (accepted.isPresent()) {
					if (accepted.get().getMimeType().equals(MimeType.TEXT_PLAIN)) {
						Optional<ResourceType> detected = TypeDetector.detect(asByteSource(), canonicalURI.toURL(), null);
						if (detected.isPresent()) {
							return detected.get();
						}
					}
					return accepted.get();
				}
			}
		} catch (Exception e) {
			log.warn("Error while detecting resource type from content type header: {}", e);
		}
		return type;
	}

	private String contentType() throws IOException {
		try {
			return fetched().contentType();
		} catch (RemoteFetchLimits.LimitExceeded e) {
			return e.contentType();
		}
	}

	private RemoteFetchLimits.Fetched fetched() throws IOException {
		Map<String, String> headers = acceptedResourceTypes == null
				? Map.of()
				: Map.of("Accept", acceptedResourceTypes.stream()
						.map(ResourceType::getMimeType).map(MimeType::toString).collect(Collectors.joining(", ")));
		return RemoteFetchLimits.fetch(canonicalURI.toURL(), headers);
	}
}
