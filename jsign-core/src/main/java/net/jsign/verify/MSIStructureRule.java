/*
 * Copyright 2026 Emmanuel Bourg
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package net.jsign.verify;

import java.io.IOException;

import net.jsign.msi.MSIFile;

import static net.jsign.verify.CheckResult.Status.*;

/**
 * Verification rule checking if the structure of a MSI file is accepted by Windows.
 *
 * @since 8.0
 */
class MSIStructureRule extends VerificationRule {

    @Override
    public String getName() {
        return "MSI Structure";
    }

    @Override
    public CheckResult check(VerificationContext context) throws IOException {
        long trailingDataSize = ((MSIFile) context.getSignable()).getTrailingDataSize();
        if (trailingDataSize == 0) {
            return new CheckResult(getName(), PASSED, "The file has no data after the last sector");
        } else {
            return new CheckResult(getName(), FAILED, "The file contains " + trailingDataSize + " bytes after the last sector");
        }
    }
}
