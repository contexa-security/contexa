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
package io.contexa.contexaiam.admin.promptquality.version;

import io.contexa.contexacore.std.components.prompt.version.PromptAssembler;
import io.contexa.contexacore.std.components.prompt.version.PromptVersionDocumentException;
import io.contexa.contexacore.std.components.prompt.version.PromptVersionProblem;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * The document folder: each node reads the folder the setting {@code contexa.prompt.versions.directory}
 * names at start and every minute. A document not registered yet, or one whose text changed, is saved as the next
 * version; the same document read again, or by another node, is the version it already is (the origin is unique). A
 * document that cannot be saved is not registered, and why is written to the scan record and logged as a warning.
 */
public class PromptVersionFolderScanner {

    private static final Logger log = LoggerFactory.getLogger(PromptVersionFolderScanner.class);

    /** The largest document the folder reads, in bytes. */
    static final long MAX_DOCUMENT_BYTES = 1_000_000L;

    private static final ObjectMapper JSON = JsonMapper.builder().build();

    /** Why a document, or the folder itself, could not be read, apart from the problems of its content. */
    public enum Failure {
        /** The path is not a folder this node can read. */
        NOT_A_FOLDER,
        /** The document is larger than the folder reads; the detail is the limit in bytes. */
        TOO_LARGE,
        /** The document or the folder could not be read, or the version not saved; the detail is what was thrown. */
        FAILED,
        /** A line an earlier build recorded; the detail is the line. */
        RECORDED
    }

    /**
     * A document that is not registered, and why: the problems of its content, or a failure with its detail.
     *
     * @param document the file name, or the folder when it could not be read
     */
    public record Unregistered(String document, List<PromptVersionProblem> problems, Failure failure, String detail) {

        public Unregistered {
            problems = problems == null ? List.of() : List.copyOf(problems);
        }

        /** The line of the log: the document and its problems by their codes. */
        @Override
        public String toString() {
            String why = failure == null
                    ? problems.stream().map(PromptVersionFolderScanner::reason).collect(Collectors.joining(", "))
                    : failure + (detail != null ? " (" + detail + ")" : "");
            return document != null ? document + ": " + why : why;
        }
    }

    /** What one reading of the folder found. */
    public record Scan(int documents, int registered, List<Unregistered> errors) {

        public Scan {
            errors = List.copyOf(errors);
        }
    }

    private final Supplier<JdbcTemplate> jdbc;
    private final PromptVersionService versions;
    private final Path folder;
    private final String node;
    private final Supplier<PromptAssembler.LengthLimit> limit;

    public PromptVersionFolderScanner(Supplier<JdbcTemplate> jdbc, PromptVersionService versions, Path folder,
                                      String node, Supplier<PromptAssembler.LengthLimit> limit) {
        this.jdbc = Objects.requireNonNull(jdbc, "jdbc");
        this.versions = Objects.requireNonNull(versions, "versions");
        this.folder = Objects.requireNonNull(folder, "folder");
        this.node = node != null && !node.isBlank() ? node : "node";
        this.limit = limit != null ? limit : () -> null;
    }

    /** Reads the folder once and records what it found. */
    public Scan scan() {
        List<Unregistered> errors = new ArrayList<>();
        int documents = 0;
        int registered = 0;
        if (!Files.isDirectory(folder)) {
            errors.add(new Unregistered(folder.toString(), null, Failure.NOT_A_FOLDER, null));
        }
        else {
            List<Path> files;
            try (Stream<Path> listed = Files.list(folder)) {
                files = listed.filter(Files::isRegularFile).filter(PromptVersionFolderScanner::isDocument).sorted()
                        .toList();
            }
            catch (IOException failure) {
                files = List.of();
                errors.add(failed(folder.toString(), failure));
            }
            for (Path file : files) {
                documents++;
                String name = file.getFileName().toString();
                try {
                    if (Files.size(file) > MAX_DOCUMENT_BYTES) {
                        errors.add(new Unregistered(name, null, Failure.TOO_LARGE, String.valueOf(MAX_DOCUMENT_BYTES)));
                        continue;
                    }
                    String text = Files.readString(file, StandardCharsets.UTF_8);
                    PromptVersionService.Saved saved = versions.create(PromptVersionService.PLATFORM_SCOPE, text,
                            PromptVersionRecord.FOLDER, name, PromptVersionAudit.FOLDER_ACTOR + node, limit.get());
                    if (saved.made()) {
                        registered++;
                    }
                }
                catch (PromptVersionDocumentException refused) {
                    errors.add(new Unregistered(name, refused.problems(), null, null));
                }
                catch (IOException | RuntimeException failure) {
                    errors.add(failed(name, failure));
                }
            }
        }
        for (Unregistered error : errors) {
            log.warn("[PromptVersionFolder] a document is not registered: {}", error);
        }
        record(documents, registered, errors);
        return new Scan(documents, registered, errors);
    }

    private static Unregistered failed(String document, Exception failure) {
        return new Unregistered(document, null, Failure.FAILED,
                failure.getClass().getSimpleName() + ": " + failure.getMessage());
    }

    /** The documents a scan record names as not registered; a record of an earlier build holds a line for each. */
    static List<Unregistered> recorded(String stored) {
        if (stored == null || stored.isBlank()) {
            return List.of();
        }
        if (stored.startsWith("[")) {
            try {
                return List.of(JSON.readValue(stored, Unregistered[].class));
            }
            catch (JacksonException unreadable) {
                log.error("[PromptVersionFolder] a scan record could not be read", unreadable);
            }
        }
        return Arrays.stream(stored.split("\n")).map(String::trim).filter(line -> !line.isEmpty())
                .map(line -> new Unregistered(null, null, Failure.RECORDED, line)).toList();
    }

    private void record(int documents, int registered, List<Unregistered> errors) {
        try {
            jdbc.get().update("insert into ctxa_prompt_version_folder_scan (node_name, folder, scanned_at,"
                    + " document_count, registered_count, errors) values (?, ?, ?, ?, ?, ?)", node, folder.toString(),
                    Timestamp.from(versions.now()), documents, registered, errors.isEmpty() ? null
                            : JSON.writeValueAsString(errors));
        }
        catch (RuntimeException failure) {
            log.error("[PromptVersionFolder] the scan of {} could not be recorded", folder, failure);
        }
    }

    private static boolean isDocument(Path file) {
        String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
        return name.endsWith(".yaml") || name.endsWith(".yml");
    }

    private static String reason(PromptVersionProblem problem) {
        return problem.code() + (problem.where() != null ? " at " + problem.where() : "")
                + (problem.detail() != null ? " (" + problem.detail() + ")" : "");
    }
}
