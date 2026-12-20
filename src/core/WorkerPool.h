/*
MIT License

Copyright (c) 2026 Alexandre GARCIN

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

#pragma once

#include <utils/Pool.h>

#include <condition_variable>
#include <cstddef>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace transport {

/**
 * @brief Fixed-size pool of worker threads that can be joined without being destroyed.
 *
 * The dispatch contract is `utils::Pool`'s: `Dispatch` runs a completion on a worker, throws
 * `QueueStopped` once `Stop` ran, and queued completions are drained before the workers exit.
 * The addition is `Join`: it waits for the workers to exit while the pool object stays in place,
 * on a thread that is not one of them.
 *
 * That separation is what makes `Server`'s shutdown safe. Sessions are detached coroutines that
 * keep the shared server state alive; when the handle is already gone, the coroutine frame can
 * drop the last reference to that state from a handler worker. If the state still owned its
 * pools, its destructor would then destroy the pool from inside that pool's own worker thread,
 * and joining a thread from itself fails with `std::system_error(EDEADLK)` out of a destructor -
 * which terminates the process. `Server` joins its pools explicitly before releasing the state,
 * so by the time the state can be destroyed no worker is running any more.
 */
template <std::size_t SIZE>
class WorkerPool {
public:
   /**
    * @brief Start the worker threads.
    *
    * @param name Pool name, reported by `QueueStopped`.
    */
   explicit WorkerPool(std::string_view name)
      : name_{name} {

      workers_.reserve(SIZE);

      for (std::size_t i = 0; i < SIZE; ++i) {
         workers_.emplace_back([this] {
            Run();
         });
      }
   }

   /** @brief Stop accepting work, join the workers and release the threads. */
   ~WorkerPool() {
      Stop();
      Join();
   }

   WorkerPool(WorkerPool const&)            = delete;
   WorkerPool& operator=(WorkerPool const&) = delete;
   WorkerPool(WorkerPool&&)                 = delete;
   WorkerPool& operator=(WorkerPool&&)      = delete;

   /**
    * @brief Queue a completion for a worker thread.
    *
    * @param completion Work to run.
    *
    * @throws QueueStopped when `Stop()` has already been called.
    */
   void Dispatch(std::function<void()> completion) {
      {
         std::scoped_lock lock{mutex_};
         if (stopping_) {
            throw QueueStopped(name_);
         }

         queue_.push_back(std::move(completion));
      }

      cv_.notify_one();
   }

   /** @brief Refuse new work; queued completions still run before the workers exit. */
   void Stop() noexcept {
      {
         std::scoped_lock lock{mutex_};
         stopping_ = true;
      }

      cv_.notify_all();
   }

   /**
    * @brief Wait for every worker to finish the queue and exit.
    *
    * @note Idempotent. A worker that destroys its own pool cannot join itself: that one thread is
    *       detached instead of joined, which is the only outcome that neither throws nor terminates
    *       in a destructor. Server never relies on it, because it joins from the caller's thread.
    */
   void Join() noexcept {
      Stop();

      for (auto& worker : workers_) {
         if (!worker.joinable()) {
            continue;
         }

         if (worker.get_id() == std::this_thread::get_id()) {
            worker.detach();
            continue;
         }

         worker.join();
      }
   }

private:
   /** @brief Worker loop: run queued completions, exit once stopped and drained. */
   void Run() {
      for (;;) {
         std::function<void()> task{};
         {
            std::unique_lock lock{mutex_};
            cv_.wait(lock, [this] {
               return stopping_ || !queue_.empty();
            });

            // Queued work is drained even after Stop(): it was accepted when Dispatch returned,
            // and dropping it would resolve nothing the producer is waiting on.
            if (queue_.empty()) {
               return;
            }

            task = std::move(queue_.front());
            queue_.pop_front();
         }

         task();
      }
   }

   std::string                       name_{};
   std::mutex                        mutex_{};
   std::condition_variable           cv_{};
   std::deque<std::function<void()>> queue_{};
   bool                              stopping_{false};
   std::vector<std::thread>          workers_{};
};

}  // namespace transport
