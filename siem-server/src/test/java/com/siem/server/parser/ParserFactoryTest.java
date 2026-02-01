package com.siem.server.parser;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
class ParserFactoryTest {

    @Autowired
    private ParserFactory parserFactory;

    @Test
    void testGetParserWithNull() {
        LogParser parser = parserFactory.getParser(null);
        assertNull(parser, "Parser should be null when log type is null");
    }

    @Test
    void testGetParserWithUnknownType() {
        LogParser parser = parserFactory.getParser("unknown");
        assertNull(parser, "Parser should be null for unknown log types");
    }

    @Test
    void testGetParserWithSyslog() {
        LogParser parser = parserFactory.getParser("syslog");
        assertNotNull(parser, "Syslog parser should be provided");
        assertTrue(parser instanceof SyslogParser, "Expected SyslogParser instance");
    }

    @Test
    void testGetParserWithWindows() {
        LogParser parser = parserFactory.getParser("windows");
        assertNotNull(parser, "Windows parser should be provided");
        assertTrue(parser instanceof WindowsEventParser, "Expected WindowsEventParser instance");
    }

    @Test
    void testGetParserWithWeb() {
        LogParser parser = parserFactory.getParser("web");
        assertNotNull(parser, "Web access parser should be provided");
        assertTrue(parser instanceof WebAccessParser, "Expected WebAccessParser instance");
    }
}
