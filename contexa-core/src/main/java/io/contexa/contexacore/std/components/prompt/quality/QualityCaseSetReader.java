/*
 * Copyright 2026 The Contexa Project
 *
 * The Contexa Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */
package io.contexa.contexacore.std.components.prompt.quality;

import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacommon.json.JsonNodeValues;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.GZIPInputStream;

/**
 * Reads a set of labelled cases from its document, and the default set Contexa ships as a product resource.
 * The document is JSON: the name of the set and its cases, each a finished case with its whole input
 * ({@link QualityCaseDocuments}).
 */
public final class QualityCaseSetReader {

    /** The default set of the security decision prompt: the 60 cases and the 10 control cases, compressed. */
    public static final String CONTEXA_DEFAULT_RESOURCE =
            "prompt-quality/cortex.security-decision/contexa-default-cases.json.gz";

    /** The version of the form of the document this reader reads. */
    public static final int DOCUMENT_FORMAT = 1;

    private static final ObjectMapper JSON = ContexaJsonMappers.mapper();

    private QualityCaseSetReader() {
    }

    /** The default set Contexa ships. It is read from the resource on each call; the caller keeps what it needs. */
    public static QualityCaseSet contexaDefault() {
        try (InputStream resource = QualityCaseSetReader.class.getClassLoader()
                .getResourceAsStream(CONTEXA_DEFAULT_RESOURCE)) {
            if (resource == null) {
                throw new IllegalStateException("The default case set is missing: " + CONTEXA_DEFAULT_RESOURCE);
            }
            try (GZIPInputStream json = new GZIPInputStream(resource)) {
                return read(json, QualityCaseOrigin.CONTEXA);
            }
        }
        catch (IOException exception) {
            throw new UncheckedIOException(exception);
        }
    }

    /**
     * The set of the JSON document, its cases marked as coming from the origin.
     *
     * @throws IOException when the stream cannot be read or its text is no JSON
     */
    public static QualityCaseSet read(InputStream json, QualityCaseOrigin origin) throws IOException {
        JsonNode document;
        try {
            document = JSON.readTree(json);
        }
        catch (JacksonException exception) {
            throw new IOException(exception.getMessage(), exception);
        }
        return read(document, origin);
    }

    /** The set of the document, its cases marked as coming from the origin. */
    public static QualityCaseSet read(JsonNode document, QualityCaseOrigin origin) {
        if (document == null || JsonNodeValues.asInt(document.path("format"), -1) != DOCUMENT_FORMAT) {
            throw new IllegalArgumentException("The case set document is not of format " + DOCUMENT_FORMAT);
        }
        List<QualityCase> cases = new ArrayList<>();
        for (JsonNode item : document.path("cases")) {
            cases.add(QualityCaseDocuments.read(item, origin, null));
        }
        return new QualityCaseSet(JsonNodeValues.asText(document.path("name"), null), cases);
    }
}
