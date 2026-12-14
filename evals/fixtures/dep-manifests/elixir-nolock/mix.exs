defmodule ElixirNolock.MixProject do
  use Mix.Project

  def project do
    [
      app: :elixir_nolock,
      version: "0.1.0",
      elixir: "~> 1.14",
      deps: deps()
    ]
  end

  defp deps do
    [
      {:phoenix, "~> 1.6"},
      {:ecto_sql, "~> 3.7"},
      {:poison, ">= 0.0.0"},
      {:plug_crypto, "~> 1.2"}
    ]
  end
end
