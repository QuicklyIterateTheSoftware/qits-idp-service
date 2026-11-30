package eu.wohlben.qits.idp;

import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.junit.ArchTests;
import eu.wohlben.qits.archrules.IdRules;

/**
 * The platform's shared ArchUnit rules over this repository's classes (qits-2910): refuses {@code
 * UUID.randomUUID()} outside a method annotated {@code @RandomUuid}, since new ids are minted
 * UUIDv7 with {@code Ids.newId()}. The row ids this service mints (users, sessions, register
 * tokens, workstation credentials, commissioned tokens, devices) are the target; {@code
 * RandomSecret} and {@code TokenValue} mint the actual secret/token VALUES and are untouched by
 * this migration — they stay fully random on purpose.
 */
@AnalyzeClasses(
    packages = "eu.wohlben.qits.idp",
    importOptions = ImportOption.DoNotIncludeTests.class)
class ArchRulesTest {

  @ArchTest static final ArchTests IDS = ArchTests.in(IdRules.class);
}
