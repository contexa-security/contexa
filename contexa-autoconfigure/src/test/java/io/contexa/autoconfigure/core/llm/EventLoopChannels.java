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
package io.contexa.autoconfigure.core.llm;

import io.netty.channel.EventLoopGroup;
import io.netty.channel.SingleThreadIoEventLoop;
import io.netty.util.concurrent.EventExecutor;
import reactor.netty.resources.LoopResources;

import java.lang.reflect.Method;

/**
 * The channels registered on the client event loops of Reactor Netty resources: the connections, and a name lookup's
 * socket. Netty 4.2's event loops answer -1 to the public registeredChannels() and refuse registeredChannelsIterator();
 * the count is kept by SingleThreadIoEventLoop's protected getNumOfRegisteredChannels(), read here.
 */
final class EventLoopChannels {

    private EventLoopChannels() {
    }

    static int of(LoopResources resources) {
        EventLoopGroup group = resources.onClient(LoopResources.DEFAULT_NATIVE);
        int channels = 0;
        for (EventExecutor executor : group) {
            if (executor instanceof SingleThreadIoEventLoop loop) {
                channels += registered(loop);
            }
        }
        return channels;
    }

    private static int registered(SingleThreadIoEventLoop loop) {
        try {
            Method count = SingleThreadIoEventLoop.class.getDeclaredMethod("getNumOfRegisteredChannels");
            count.setAccessible(true);
            return (int) count.invoke(loop);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("Netty no longer counts the channels of an event loop", e);
        }
    }
}
