# frozen_string_literal: true

require "tempfile"
require "fileutils"
ENV["SPAROID_CACHE_PATH"] ||= Tempfile.new("sparoid_cache").path
ENV.delete("SPAROID_IP_SERVICES")
ENV.delete("SPAROID_IP_REFRESH_INTERVAL")

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
require "sparoid"

require "minitest/stub_const"
require "minitest/autorun"
require "webmock/minitest"
