/*
 * Copyright 2026 Sly Technologies Inc
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.slytechs.sdk.jnetpcap;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import com.slytechs.sdk.common.license.ProductConfig;

/**
 * Path and property coverage for GitHub issue #15.
 *
 * @see <a href="https://github.com/slytechs-repos/jnetpcap-sdk/issues/15">issue 15</a>
 */
@Tag("bugfix")
@Tag("gh-15")
class GH15LicensePathTest {

	private static final String DOCUMENTED = "jnetpcap.license.key";
	private static final String LEGACY = "jnetpcap.lic.license.key";
	private static final String DOCUMENTED_KEY = "DOCUMENTED-KEY-0123456789AB";
	private static final String LEGACY_KEY = "LEGACY-KEY-0123456789ABCDEF";

	@Test
	void licenseFilePathHasOneHomeAndIsWindowsLegal() {
		ProductConfig cfg = Pcap.licenseProductConfig();
		assertEquals(".jnetpcap", cfg.homeDir);
		assertEquals("jnetpcap", cfg.fsName);

		String home = "C:\\Users\\67343";
		String path = home + "\\" + cfg.homeDir + "\\" + cfg.fsName + ".lic";

		assertEquals(home + "\\.jnetpcap\\jnetpcap.lic", path);
		assertFalse(path.substring(home.length()).contains(home));
		assertFalse(path.contains(".lic.lic"));
		assertEquals(1, path.indexOf(':'));
	}

	@Test
	void legacyPropertyUsedWhenItIsTheOnlyKey() throws Exception {
		isolated(() -> {
			System.setProperty(LEGACY, LEGACY_KEY);
			assertEquals(LEGACY_KEY, Pcap.resolveLicenseKey());
		});
	}

	@Test
	void documentedPropertyWinsOverLegacy() throws Exception {
		isolated(() -> {
			System.setProperty(DOCUMENTED, DOCUMENTED_KEY);
			System.setProperty(LEGACY, LEGACY_KEY);
			assertEquals(DOCUMENTED_KEY, Pcap.resolveLicenseKey());
		});
	}

	/** Clears license properties and points {@code user.home} at an empty directory. */
	private static void isolated(Runnable action) throws IOException {
		String[] names = { DOCUMENTED, "jnetpcap.license.dir", LEGACY, "license.key", "license.dir" };
		Map<String, String> saved = new HashMap<>();
		String previousHome = System.getProperty("user.home");
		Path home = Files.createTempDirectory("gh15-home");
		try {
			for (String name : names) {
				saved.put(name, System.getProperty(name));
				System.clearProperty(name);
			}
			System.setProperty("user.home", home.toString());
			action.run();
		} finally {
			if (previousHome == null)
				System.clearProperty("user.home");
			else
				System.setProperty("user.home", previousHome);
			for (Map.Entry<String, String> entry : saved.entrySet()) {
				if (entry.getValue() == null)
					System.clearProperty(entry.getKey());
				else
					System.setProperty(entry.getKey(), entry.getValue());
			}
		}
	}
}
