package org.oneedtech.inspect.vc.resource;

import java.io.IOException;
import java.io.InputStream;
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
import org.oneedtech.inspect.vc.util.RemoteFetcher;

import com.google.common.io.ByteSource;

/**
 * A {@link UriResource} read through a {@link RemoteFetcher}. The URI is fetched once, on first use.
 */
public class RemoteFetcherUriResource extends UriResource {
	private static final Logger log = LogManager.getLogger();

	private final RemoteFetcher fetcher;
	private Fetched fetched;

	public RemoteFetcherUriResource(RemoteFetcher fetcher, URI uri) {
		this(fetcher, uri, null, Collections.emptyList());
	}

	public RemoteFetcherUriResource(RemoteFetcher fetcher, URI uri, ResourceType type,
			List<ResourceType> acceptedResourceTypes) {
		super(uri, type, acceptedResourceTypes);
		this.fetcher = fetcher;
	}

	/**
	 * Returns a fetcher-backed resource when {@code fetcher} is not {@code null}, otherwise a plain
	 * {@link UriResource}.
	 */
	public static UriResource of(RemoteFetcher fetcher, URI uri, ResourceType type,
			List<ResourceType> acceptedResourceTypes) {
		return fetcher == null
				? new UriResource(uri, type, acceptedResourceTypes)
				: new RemoteFetcherUriResource(fetcher, uri, type, acceptedResourceTypes);
	}

	public static UriResource of(RemoteFetcher fetcher, URI uri) {
		return fetcher == null ? new UriResource(uri) : new RemoteFetcherUriResource(fetcher, uri);
	}

	@Override
	public ByteSource asByteSource() {
		return new ByteSource() {
			@Override
			public InputStream openStream() throws IOException {
				Fetched response = fetched();
				if (!response.successful()) {
					throw new IOException("HTTP " + response.status() + " from " + canonicalURI);
				}
				return ByteSource.wrap(response.body()).openStream();
			}
		};
	}

	@Override
	public boolean exists() {
		try {
			return fetched().status() < 400;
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
			String contentType = fetched().contentType();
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

	private synchronized Fetched fetched() throws IOException {
		if (fetched == null) {
			Map<String, String> headers = acceptedResourceTypes == null || acceptedResourceTypes.isEmpty()
					? Map.of()
					: Map.of("Accept", acceptedResourceTypes.stream()
							.map(ResourceType::getMimeType).map(MimeType::toString).collect(Collectors.joining(",")));
			try (RemoteFetcher.Response response = fetcher.fetch(canonicalURI, headers)) {
				fetched = new Fetched(response.status(), response.contentType(), response.body().readAllBytes());
			}
		}
		return fetched;
	}

	private record Fetched(int status, String contentType, byte[] body) {
		boolean successful() {
			return status >= 200 && status < 300;
		}
	}
}
