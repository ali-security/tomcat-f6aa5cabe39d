/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http2;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicReference;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.Tomcat;
import org.apache.coyote.Adapter;
import org.apache.coyote.Request;
import org.apache.coyote.http11.upgrade.InternalHttpUpgradeHandler;
import org.apache.tomcat.util.net.SocketWrapperBase;

/**
 * Tests for the counting of active (remote) HTTP/2 streams (CVE-2024-34750).
 * <p>
 * Every path that sends the end of stream must remove the stream from the count
 * of active streams. If it does not, the count never returns to zero, the keep
 * alive timeout is never applied to the connection (an infinite timeout is used
 * instead) and the connection is never closed.
 */
public class TestHttp2ActiveStreamCount extends Http2TestBase {

    private static final AtomicReference<Http2UpgradeHandler> HANDLER = new AtomicReference<>();


    /*
     * A response with trailer fields sends the end of stream on the trailer
     * HEADERS frame (writeHeaders), not on a DATA frame.
     */
    @Test
    public void testTrailerHeadersRemoveStreamFromActiveCount() throws Exception {
        startWithTesterHttp2();

        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);
        buildGetRequest(frameHeader, headersPayload, null, 3, "/trailers");
        writeFrame(frameHeader, headersPayload);

        // Headers, body, trailer headers
        parser.readFrame();
        parser.readFrame();
        parser.readFrame();
        Assert.assertTrue(output.getTrace(), output.getTrace().endsWith(
                "3-Header-[x-trailer]-[done]\n3-HeadersEnd\n3-EndOfStream\n"));

        awaitActiveStreamCount(HANDLER.get(), 0);
    }


    /*
     * A response with a body sends the end of stream on the last DATA frame
     * (writeBody).
     */
    @Test
    public void testBodyResponseRemovesStreamFromActiveCount() throws Exception {
        startWithTesterHttp2();

        sendSimpleGetRequest(3);
        readSimpleGetResponse();
        Assert.assertTrue(output.getTrace(), output.getTrace().contains("3-EndOfStream\n"));

        awaitActiveStreamCount(HANDLER.get(), 0);
    }


    /*
     * In 9.0.69 a PRIORITY frame for an idle stream creates the Stream (see
     * reprioritise()). The HEADERS frame that follows must still count it as
     * active, else the end of the response takes the count below zero.
     */
    @Test
    public void testStreamCreatedByPriorityFrameIsCounted() throws Exception {
        startWithTesterHttp2();

        sendPriority(3, 0, 15);
        sendSimpleGetRequest(3);
        readSimpleGetResponse();
        Assert.assertTrue(output.getTrace(), output.getTrace().contains("3-EndOfStream\n"));

        awaitActiveStreamCount(HANDLER.get(), 0);
    }


    @Test
    public void testStreamNotRemovedFromActiveCountIfNeverAdded() throws Exception {
        Http2UpgradeHandler handler = new Http2UpgradeHandler(new Http2Protocol(), null, null);
        Stream stream = new Stream(Integer.valueOf(3), handler);

        handler.decrementActiveRemoteStreamCount(stream);
        Assert.assertEquals(0, handler.activeRemoteStreamCount.get());
    }


    @Test
    public void testSentEndOfStreamRemovesStreamFromActiveCountOnceOnly() throws Exception {
        Http2UpgradeHandler handler = new Http2UpgradeHandler(new Http2Protocol(), null, null);
        Stream stream = new Stream(Integer.valueOf(3), handler);

        stream.receivedStartOfHeaders(false);
        stream.incrementActiveRemoteStreamCount();
        stream.incrementActiveRemoteStreamCount();
        Assert.assertEquals("Stream added to the active stream count more than once",
                1, handler.activeRemoteStreamCount.get());
        stream.receivedEndOfStream();
        Assert.assertTrue(stream.isActive());

        handler.sentEndOfStream(stream);
        Assert.assertFalse(stream.isActive());
        Assert.assertEquals(0, handler.activeRemoteStreamCount.get());

        handler.sentEndOfStream(stream);
        Assert.assertEquals("Stream removed from the active stream count more than once",
                0, handler.activeRemoteStreamCount.get());
    }


    private void startWithTesterHttp2() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Connector connector = tomcat.getConnector();
        Assert.assertTrue(connector.setProperty("useAsyncIO", Boolean.toString(useAsyncIO)));
        http2Protocol = new TesterHttp2Protocol();
        http2Protocol.setReadTimeout(10000);
        http2Protocol.setWriteTimeout(10000);
        http2Protocol.setKeepAliveTimeout(25000);
        http2Protocol.setStreamReadTimeout(5000);
        http2Protocol.setStreamWriteTimeout(5000);
        http2Protocol.setMaxConcurrentStreams(200);
        connector.addUpgradeProtocol(http2Protocol);

        Context ctxt = tomcat.addContext("", null);
        Tomcat.addServlet(ctxt, "simple", new SimpleServlet());
        ctxt.addServletMappingDecoded("/simple", "simple");
        Tomcat.addServlet(ctxt, "trailers", new TrailerServlet());
        ctxt.addServletMappingDecoded("/trailers", "trailers");
        tomcat.start();

        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse();
        output.clearTrace();

        // The upgrade request (stream 1) has completed
        awaitActiveStreamCount(HANDLER.get(), 0);
    }


    /*
     * The count is updated on the thread writing the response, which is not the
     * thread running the test, so allow some time for it to be reached.
     */
    private static void awaitActiveStreamCount(Http2UpgradeHandler handler, int expected)
            throws InterruptedException {
        int count = handler.activeRemoteStreamCount.get();
        long endTime = System.currentTimeMillis() + 10000;
        while (count != expected && System.currentTimeMillis() < endTime) {
            Thread.sleep(20);
            count = handler.activeRemoteStreamCount.get();
        }
        Assert.assertEquals("Unexpected count of active streams", expected, count);
    }


    private static class TrailerServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            resp.setTrailerFields(() -> Collections.singletonMap("x-trailer", "done"));
            resp.setContentType("text/plain");
            resp.getWriter().print("OK");
        }
    }


    private static class TesterHttp2Protocol extends Http2Protocol {

        @Override
        public String getHttpUpgradeName(boolean isSSLEnabled) {
            return "h2c";
        }

        @Override
        public InternalHttpUpgradeHandler getInternalUpgradeHandler(SocketWrapperBase<?> socketWrapper,
                Adapter adapter, Request coyoteRequest) {
            Http2UpgradeHandler handler = (Http2UpgradeHandler) super.getInternalUpgradeHandler(
                    socketWrapper, adapter, coyoteRequest);
            HANDLER.set(handler);
            return handler;
        }
    }
}
