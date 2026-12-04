defmodule Boruta.Openid.VerifiablePresentationsTest do
  use Boruta.DataCase

  alias Boruta.Ecto.OauthMapper
  alias Boruta.Oauth.Client
  alias Boruta.Openid.VerifiablePresentations
  alias Boruta.Support.TLSServer

  setup do
    client =
      Boruta.Factory.insert(:client, id_token_signature_alg: "RS256")
      |> OauthMapper.to_oauth_schema()

    {:ok, client: client}
  end

  describe "response type and presentation definition selection" do
    test "keeps OAuth response types and rejects unsupported response types" do
      assert VerifiablePresentations.check_client_metadata(%{"anything" => true}) == :ok

      assert VerifiablePresentations.response_types("code id_token", "", %{}) == [
               "code",
               "id_token"
             ]

      assert VerifiablePresentations.response_types("id_token vp_token", "", %{}) == [
               "id_token",
               "vp_token"
             ]

      assert VerifiablePresentations.response_types("unsupported", "", %{}) == []
    end

    test "keeps vp_token only when its presentation scope is configured" do
      configuration = %{"employee" => %{definition: %{"id" => "employee"}}}

      assert VerifiablePresentations.response_types(
               "vp_token",
               "openid employee",
               configuration
             ) == ["vp_token"]

      assert VerifiablePresentations.response_types("vp_token", "openid", configuration) == [
               "id_token"
             ]
    end

    test "selects a scoped presentation definition" do
      definition = %{"id" => "employee"}
      configuration = %{"employee" => %{definition: definition}}

      assert VerifiablePresentations.presentation_definition(
               ["vp_token"],
               configuration,
               "openid employee"
             ) == {:ok, "employee", definition}

      assert VerifiablePresentations.presentation_definition(
               ["vp_token"],
               configuration,
               "openid"
             ) == {:ok, nil, nil}

      assert VerifiablePresentations.presentation_definition(
               ["id_token"],
               configuration,
               "employee"
             ) == {:ok, nil, nil}
    end
  end

  describe "validate_presentation/3" do
    setup do
      signer =
        Joken.Signer.create("RS256", %{"pem" => private_key_fixture()}, %{
          "jwk" => jwk_fixture(),
          "kid" =>
            "did:jwk:eyJlIjoiQVFBQiIsImt0eSI6IlJTQSIsIm4iOiIxUGFQX2diWGl4NWl0alJDYWVndklfQjNhRk9lb3hsd1BQTHZmTEhHQTRRZkRtVk9mOGNVOE91WkZBWXpMQXJXM1BubndXV3kzOW5WSk94NDJRUlZHQ0dkVUNtVjdzaERIUnNyODYtMkRsTDdwd1VhOVF5SHNUajg0ZkFKbjJGdjloOW1xckl2VXpBdEVZUmxHRnZqVlRHQ3d6RXVsbHBzQjBHSmFmb3BVVEZieThXZFNxM2RHTEpCQjFyLVE4UXRabkF4eHZvbGh3T21Za0Jra2lkZWZtbTQ4WDdoRlhMMmNTSm0yRzd3UXlpbk9leV9VOHhEWjY4bWdUYWtpcVMyUnRqbkZEMGRucEJsNUNZVGU0czZvWktFeUZpRk5pVzRLa1IxR1Zqc0t3WTlvQzJ0cHlRMEFFVU12azlUOVZkSWx0U0lpQXZPS2x3RnpMNDljZ3daRHcifQ",
          "typ" => "openid4vci-proof+jwt"
        })

      {:ok, expired_credential, _claims} =
        VerifiablePresentations.Token.generate_and_sign(
          %{
            "exp" => 0
          },
          signer
        )

      {:ok, expired_vp_token, _claims} =
        VerifiablePresentations.Token.generate_and_sign(
          %{
            "iss" => did_jwk_fixture(),
            "vp" => %{
              "verifiableCredential" => [expired_credential]
            }
          },
          signer
        )

      {:ok, credential, _claims} =
        VerifiablePresentations.Token.generate_and_sign(
          %{
            "exp" => :os.system_time(:second) + 10,
            "vc" => %{
              "validFrom" => DateTime.utc_now() |> DateTime.add(-10) |> DateTime.to_iso8601(),
              "type" => ["VerifiableAttestation"],
              "test" => "pattern"
            }
          },
          signer
        )

      {:ok, vp_token, _claims} =
        VerifiablePresentations.Token.generate_and_sign(
          %{
            "iss" => did_jwk_fixture(),
            "vp" => %{
              "verifiableCredential" => [credential]
            }
          },
          signer
        )

      {:ok, vp_token: vp_token, expired_vp_token: expired_vp_token}
    end

    test "returns an error when presentation submission is invalid", %{vp_token: vp_token} do
      presentation_submission = %{}

      presentation_definition = %{
        "id" => "test",
        "format" => %{"jwt_vc" => %{"alg" => ["ES256'"]}, "jwt_vp" => %{"alg" => ["ES256"]}},
        "input_descriptors" => [
          %{
            "id" => "test",
            "format" => %{"jwt_vc" => %{"alg" => ["ES256"]}},
            "constraints" => %{
              "fields" => [
                %{
                  "path" => ["$.vc.type"],
                  "filter" => %{
                    "type" => "array",
                    "contains" => %{"const" => "VerifiableAttestation"}
                  }
                }
              ]
            }
          }
        ]
      }

      assert VerifiablePresentations.validate_presentation(
               vp_token,
               presentation_submission,
               presentation_definition
             ) == {:error, "Required properties id, descriptor_map are missing at #."}
    end

    test "returns an error when signautre is invalid", %{expired_vp_token: vp_token} do
      presentation_submission = %{
        "id" => "test",
        "definition_id" => "test",
        "descriptor_map" => [
          %{
            "id" => "test",
            "format" => "jwt_vp",
            "path" => "$",
            "path_nested" => %{
              "id" => "test",
              "format" => "jwt_vc",
              "path" => "$.vp.verifiableCredential[0]"
            }
          }
        ]
      }

      presentation_definition = %{
        "id" => "test",
        "format" => %{"jwt_vc" => %{"alg" => ["ES256'"]}, "jwt_vp" => %{"alg" => ["ES256"]}},
        "input_descriptors" => [
          %{
            "id" => "test",
            "format" => %{"jwt_vc" => %{"alg" => ["ES256"]}},
            "constraints" => %{
              "fields" => [
                %{
                  "path" => ["$.vc.type"],
                  "filter" => %{
                    "type" => "array",
                    "contains" => %{"const" => "VerifiableAttestation"}
                  }
                }
              ]
            }
          }
        ]
      }

      assert VerifiablePresentations.validate_presentation(
               vp_token,
               presentation_submission,
               presentation_definition
             ) == {:error, "test is expired."}
    end

    test "returns ok", %{vp_token: vp_token} do
      presentation_submission = %{
        "id" => "test",
        "definition_id" => "test",
        "descriptor_map" => [
          %{
            "id" => "test",
            "format" => "jwt_vp",
            "path" => "$",
            "path_nested" => %{
              "id" => "test",
              "format" => "jwt_vc",
              "path" => "$.vp.verifiableCredential[0]"
            }
          }
        ]
      }

      presentation_definition = %{
        "id" => "test",
        "format" => %{"jwt_vc" => %{"alg" => ["ES256'"]}, "jwt_vp" => %{"alg" => ["ES256"]}},
        "input_descriptors" => [
          %{
            "id" => "test",
            "format" => %{"jwt_vc" => %{"alg" => ["ES256"]}},
            "constraints" => %{
              "fields" => [
                %{
                  "path" => ["$.vc.type"],
                  "filter" => %{
                    "type" => "array",
                    "contains" => %{"const" => "VerifiableAttestation"}
                  }
                },
                %{
                  "path" => ["$.vc.test"],
                  "filter" => %{
                    "type" => "string",
                    "pattern" => "ttern"
                  }
                }
              ]
            }
          }
        ]
      }

      assert VerifiablePresentations.validate_presentation(
               vp_token,
               presentation_submission,
               presentation_definition
             ) == :ok
    end

    test "returns ok with a vc+sd-jwt credential" do
      signer =
        Joken.Signer.create("RS256", %{"pem" => private_key_fixture()}, %{
          "jwk" => public_jwk_fixture(),
          "typ" => "vc+sd-jwt"
        })

      disclosure = sd_jwt_disclosure(["salt", "firstname", "firstname"])

      {:ok, credential_jwt, _claims} =
        VerifiablePresentations.Token.generate_and_sign(
          %{
            "iss" => "issuer",
            "exp" => :os.system_time(:second) + 10,
            "_sd" => [sd_jwt_disclosure_hash(disclosure)]
          },
          signer
        )

      sd_jwt_credential = credential_jwt <> "~" <> disclosure <> "~"

      {:ok, vp_token, _claims} =
        VerifiablePresentations.Token.generate_and_sign(
          %{
            "iss" => did_jwk_fixture(),
            "vp" => %{
              "verifiableCredential" => [sd_jwt_credential]
            }
          },
          signer
        )

      presentation_submission = %{
        "id" => "test",
        "definition_id" => "test",
        "descriptor_map" => [
          %{
            "id" => "test",
            "format" => "jwt_vp",
            "path" => "$",
            "path_nested" => %{
              "id" => "test",
              "format" => "vc+sd-jwt",
              "path" => "$.vp.verifiableCredential[0]"
            }
          }
        ]
      }

      presentation_definition = %{
        "id" => "test",
        "format" => %{"vc+sd-jwt" => %{"alg" => ["RS256"]}, "jwt_vp" => %{"alg" => ["RS256"]}},
        "input_descriptors" => [
          %{
            "id" => "test",
            "format" => %{"vc+sd-jwt" => %{"alg" => ["RS256"]}},
            "constraints" => %{
              "fields" => [
                %{
                  "path" => ["$.firstname"],
                  "filter" => %{
                    "type" => "string",
                    "pattern" => "first"
                  }
                }
              ]
            }
          }
        ]
      }

      assert VerifiablePresentations.validate_presentation(
               vp_token,
               presentation_submission,
               presentation_definition
             ) == :ok
    end

    test "returns an error when input descriptor and descriptor map counts do not match", %{
      vp_token: vp_token
    } do
      presentation_submission = %{
        "id" => "test",
        "definition_id" => "test",
        "descriptor_map" => [
          %{
            "id" => "test",
            "format" => "jwt_vp",
            "path" => "$",
            "path_nested" => %{
              "id" => "test",
              "format" => "jwt_vc",
              "path" => "$.vp.verifiableCredential[0]"
            }
          }
        ]
      }

      presentation_definition = %{
        "id" => "test",
        "format" => %{"jwt_vc" => %{"alg" => ["ES256'"]}, "jwt_vp" => %{"alg" => ["ES256"]}},
        "input_descriptors" => [
          %{
            "id" => "test",
            "format" => %{"jwt_vc" => %{"alg" => ["ES256"]}},
            "constraints" => %{
              "fields" => []
            }
          },
          %{
            "id" => "test-2",
            "format" => %{"jwt_vc" => %{"alg" => ["ES256"]}},
            "constraints" => %{
              "fields" => []
            }
          }
        ]
      }

      assert VerifiablePresentations.validate_presentation(
               vp_token,
               presentation_submission,
               presentation_definition
             ) == {:error, "Input descriptor count does not match descriptor map count."}
    end

    test "returns an error when no credentials are presented", %{vp_token: vp_token} do
      presentation_submission = %{
        "id" => "test",
        "definition_id" => "test",
        "descriptor_map" => []
      }

      presentation_definition = %{
        "id" => "test",
        "input_descriptors" => []
      }

      assert VerifiablePresentations.validate_presentation(
               vp_token,
               presentation_submission,
               presentation_definition
             ) == {:error, "No credentials presented."}
    end
  end

  describe "validate_credential/3" do
    setup do
      signer =
        Joken.Signer.create("RS256", %{"pem" => private_key_fixture()}, %{
          "jwk" => jwk_fixture(),
          "kid" =>
            "did:jwk:eyJlIjoiQVFBQiIsImt0eSI6IlJTQSIsIm4iOiIxUGFQX2diWGl4NWl0alJDYWVndklfQjNhRk9lb3hsd1BQTHZmTEhHQTRRZkRtVk9mOGNVOE91WkZBWXpMQXJXM1BubndXV3kzOW5WSk94NDJRUlZHQ0dkVUNtVjdzaERIUnNyODYtMkRsTDdwd1VhOVF5SHNUajg0ZkFKbjJGdjloOW1xckl2VXpBdEVZUmxHRnZqVlRHQ3d6RXVsbHBzQjBHSmFmb3BVVEZieThXZFNxM2RHTEpCQjFyLVE4UXRabkF4eHZvbGh3T21Za0Jra2lkZWZtbTQ4WDdoRlhMMmNTSm0yRzd3UXlpbk9leV9VOHhEWjY4bWdUYWtpcVMyUnRqbkZEMGRucEJsNUNZVGU0czZvWktFeUZpRk5pVzRLa1IxR1Zqc0t3WTlvQzJ0cHlRMEFFVU12azlUOVZkSWx0U0lpQXZPS2x3RnpMNDljZ3daRHcifQ",
          "typ" => "openid4vci-proof+jwt"
        })

      {:ok, signer: signer}
    end

    test "returns an error with unknown format" do
      assert VerifiablePresentations.validate_credential("", %{}, "unknown") ==
               {:error, "format \"unknown\" is not supported"}
    end

    test "prefers jwk header over kid when validating signature" do
      signer =
        Joken.Signer.create("RS256", %{"pem" => private_key_fixture()}, %{
          "jwk" => public_jwk_fixture(),
          "kid" => "did:example:unknown",
          "typ" => "openid4vci-proof+jwt"
        })

      {:ok, credential, _claims} =
        VerifiablePresentations.Token.generate_and_sign(
          %{
            "exp" => :os.system_time(:second) + 10,
            "vc" => %{
              "validFrom" => DateTime.utc_now() |> DateTime.add(-10) |> DateTime.to_iso8601(),
              "type" => ["VerifiableAttestation"]
            }
          },
          signer
        )

      descriptor = %{
        "id" => "test",
        "constraints" => %{
          "fields" => []
        }
      }

      assert VerifiablePresentations.validate_credential(credential, descriptor, "jwt_vc") == :ok
    end

    test "returns an error when descriptor is invalid", %{signer: signer} do
      {:ok, credential, _claims} =
        VerifiablePresentations.Token.generate_and_sign(
          %{
            "exp" => :os.system_time(:second) + 10,
            "vc" => %{
              "validFrom" => DateTime.utc_now() |> DateTime.add(-10) |> DateTime.to_iso8601(),
              "type" => ["VerifiableAttestation"],
              "test" => "pattern"
            }
          },
          signer
        )

      descriptor = %{}

      assert VerifiablePresentations.validate_credential(credential, descriptor, "jwt_vc") ==
               {:error, "descriptor is invalid."}
    end

    test "returns an error when credential expired", %{signer: signer} do
      {:ok, credential, _claims} =
        VerifiablePresentations.Token.generate_and_sign(
          %{
            "exp" => 0,
            "vc" => %{
              "validFrom" => DateTime.utc_now() |> DateTime.add(-10) |> DateTime.to_iso8601(),
              "type" => ["VerifiableAttestation"],
              "test" => "pattern"
            }
          },
          signer
        )

      descriptor = %{
        "id" => "test",
        "format" => %{"jwt_vc" => %{"alg" => ["ES256"]}},
        "constraints" => %{
          "fields" => []
        }
      }

      assert VerifiablePresentations.validate_credential(credential, descriptor, "jwt_vc") ==
               {:error, "is expired."}
    end

    test "returns an error when credential expiration is missing", %{signer: signer} do
      credential =
        sign_credential(signer, %{
          "vc" => %{
            "validFrom" => DateTime.utc_now() |> DateTime.add(-10) |> DateTime.to_iso8601()
          }
        })

      assert VerifiablePresentations.validate_credential(
               credential,
               descriptor_with_fields([]),
               "jwt_vc"
             ) == {:error, "Credential exp claim is missing."}
    end

    test "accepts a root validFrom claim", %{signer: signer} do
      credential =
        sign_credential(signer, %{
          "exp" => :os.system_time(:second) + 10,
          "validFrom" => DateTime.utc_now() |> DateTime.add(-10) |> DateTime.to_iso8601()
        })

      assert VerifiablePresentations.validate_credential(
               credential,
               descriptor_with_fields([]),
               "jwt_vc"
             ) == :ok
    end

    test "returns an error when validFrom is missing", %{signer: signer} do
      credential =
        sign_credential(signer, %{
          "exp" => :os.system_time(:second) + 10
        })

      assert VerifiablePresentations.validate_credential(
               credential,
               descriptor_with_fields([]),
               "jwt_vc"
             ) == {:error, "is invalid"}
    end

    test "returns an error when not yet valid", %{signer: signer} do
      {:ok, credential, _claims} =
        VerifiablePresentations.Token.generate_and_sign(
          %{
            "exp" => :os.system_time(:second) + 10,
            "vc" => %{
              "validFrom" => DateTime.utc_now() |> DateTime.add(10) |> DateTime.to_iso8601(),
              "type" => ["VerifiableAttestation"],
              "test" => "pattern"
            }
          },
          signer
        )

      descriptor = %{
        "id" => "test",
        "format" => %{"jwt_vc" => %{"alg" => ["ES256"]}},
        "constraints" => %{
          "fields" => [
            %{
              "path" => ["$.vc.type"],
              "filter" => %{
                "type" => "array",
                "contains" => %{"const" => "VerifiableAttestation"}
              }
            },
            %{
              "path" => ["$.vc.test"],
              "filter" => %{
                "type" => "string",
                "pattern" => "ttern"
              }
            }
          ]
        }
      }

      assert VerifiablePresentations.validate_credential(credential, descriptor, "jwt_vc") ==
               {:error, "is not yet valid."}
    end

    test "accepts a credential with a valid status-list entry", %{signer: signer} do
      status_credential = status_list_credential(signer)
      server = start_tls_server(status_credential)
      credential = credential_with_status(signer, server.url, "0")

      assert VerifiablePresentations.validate_credential(
               credential,
               descriptor_with_fields([]),
               "jwt_vc",
               server.trusted_authorities,
               ["localhost"]
             ) == :ok
    end

    test "rejects a credential with a revoked status-list entry", %{signer: signer} do
      status_credential = status_list_credential(signer)
      server = start_tls_server(status_credential)
      credential = credential_with_status(signer, server.url, "2")

      assert VerifiablePresentations.validate_credential(
               credential,
               descriptor_with_fields([]),
               "jwt_vc",
               server.trusted_authorities,
               ["localhost"]
             ) == {:error, "is revoked."}
    end

    test "rejects an invalid status-list credential", %{signer: signer} do
      server = start_tls_server("not-a-jwt")
      credential = credential_with_status(signer, server.url, "0")

      assert VerifiablePresentations.validate_credential(
               credential,
               descriptor_with_fields([]),
               "jwt_vc",
               server.trusted_authorities,
               ["localhost"]
             ) == {:error, "has an invalid status list credential."}
    end

    test "rejects a credential when its status list cannot be fetched", %{signer: signer} do
      server = start_tls_server("", status: 500)
      credential = credential_with_status(signer, server.url, "0")

      assert VerifiablePresentations.validate_credential(
               credential,
               descriptor_with_fields([]),
               "jwt_vc",
               server.trusted_authorities,
               ["localhost"]
             ) == {:error, "could not get status list."}
    end

    test "validates status list with trusted authorities", %{signer: signer} do
      {:ok, status_list_credential, _claims} =
        VerifiablePresentations.Token.generate_and_sign(
          %{
            "vc" => %{
              "credentialSubject" => %{
                "encodedList" => <<1>>,
                "statusPurpose" => "revocation"
              }
            }
          },
          signer
        )

      {:ok, server} = TLSServer.start(status_list_credential)

      on_exit(fn ->
        TLSServer.stop(server)
      end)

      {:ok, credential, _claims} =
        VerifiablePresentations.Token.generate_and_sign(
          %{
            "exp" => :os.system_time(:second) + 10,
            "vc" => %{
              "validFrom" => DateTime.utc_now() |> DateTime.add(-10) |> DateTime.to_iso8601(),
              "type" => ["VerifiableAttestation"],
              "credentialStatus" => %{
                "statusListCredential" => server.url,
                "statusListIndex" => "0"
              }
            }
          },
          signer
        )

      descriptor = %{
        "id" => "test",
        "constraints" => %{
          "fields" => []
        }
      }

      assert VerifiablePresentations.validate_credential(
               credential,
               descriptor,
               "jwt_vc",
               server.trusted_authorities,
               ["localhost"]
             ) == :ok

      assert VerifiablePresentations.validate_credential(
               credential,
               descriptor,
               "jwt_vc",
               server.wrong_trusted_authorities
             ) == {:error, "could not get status list."}

      assert VerifiablePresentations.validate_credential(
               credential,
               descriptor,
               "jwt_vc",
               server.trusted_authorities,
               ["example.com"]
             ) == {:error, "could not get status list."}
    end

    @tag :skip
    test "validates status", %{signer: signer} do
      {:ok, credential, _claims} =
        VerifiablePresentations.Token.generate_and_sign(
          %{
            "exp" => :os.system_time(:second) + 10,
            "vc" => %{
              "validFrom" => DateTime.utc_now() |> DateTime.add(-10) |> DateTime.to_iso8601(),
              "type" => ["VerifiableAttestation"],
              "test" => "pattern",
              "credentialStatus" => %{
                "statusListCredential" =>
                  "https://api-conformance.ebsi.eu/trusted-issuers-registry/v5/issuers/did:ebsi:zjHZjJ4Sy7r92BxXzFGs7qD/proxies/0x0090e5904a806f9228f88a502e4788d512288c9ba22106f16b5ae7b279ae3598/credentials/status/1",
                "statusListIndex" => "7"
              }
            }
          },
          signer
        )

      descriptor = %{
        "id" => "test",
        "format" => %{"jwt_vc" => %{"alg" => ["ES256"]}},
        "constraints" => %{
          "fields" => [
            %{
              "path" => ["$.vc.type"],
              "filter" => %{
                "type" => "array",
                "contains" => %{"const" => "VerifiableAttestation"}
              }
            },
            %{
              "path" => ["$.vc.test"],
              "filter" => %{
                "type" => "string",
                "pattern" => "ttern"
              }
            }
          ]
        }
      }

      assert VerifiablePresentations.validate_credential(credential, descriptor, "jwt_vc") ==
               {:error, "is revoked."}
    end

    test "validates contains constraint", %{signer: signer} do
      {:ok, credential, _claims} =
        VerifiablePresentations.Token.generate_and_sign(
          %{
            "exp" => :os.system_time(:second) + 10,
            "vc" => %{
              "validFrom" => DateTime.utc_now() |> DateTime.add(-10) |> DateTime.to_iso8601(),
              "type" => ["VerifiableAttestation"],
              "test" => "pattern"
            }
          },
          signer
        )

      descriptor = %{
        "id" => "test",
        "format" => %{"jwt_vc" => %{"alg" => ["ES256"]}},
        "constraints" => %{
          "fields" => [
            %{
              "path" => ["$.vc.type"],
              "filter" => %{
                "type" => "array",
                "contains" => %{"const" => "not present"}
              }
            }
          ]
        }
      }

      assert VerifiablePresentations.validate_credential(credential, descriptor, "jwt_vc") ==
               {:error, "descriptor test does not contains \"not present\"."}
    end

    test "validates pattern", %{signer: signer} do
      {:ok, credential, _claims} =
        VerifiablePresentations.Token.generate_and_sign(
          %{
            "exp" => :os.system_time(:second) + 10,
            "vc" => %{
              "validFrom" => DateTime.utc_now() |> DateTime.add(-10) |> DateTime.to_iso8601(),
              "test" => "pattern"
            }
          },
          signer
        )

      descriptor = %{
        "id" => "test",
        "format" => %{"jwt_vc" => %{"alg" => ["ES256"]}},
        "constraints" => %{
          "fields" => [
            %{
              "path" => ["$.vc.test"],
              "filter" => %{
                "type" => "string",
                "pattern" => "non-existing"
              }
            }
          ]
        }
      }

      assert VerifiablePresentations.validate_credential(credential, descriptor, "jwt_vc") ==
               {:error, "descriptor test does not contain pattern \"non-existing\"."}
    end

    test "accepts a constraint without a filter", %{signer: signer} do
      credential =
        sign_credential(signer, %{
          "exp" => :os.system_time(:second) + 10,
          "vc" => %{
            "validFrom" => DateTime.utc_now() |> DateTime.add(-10) |> DateTime.to_iso8601(),
            "test" => "value"
          }
        })

      assert VerifiablePresentations.validate_credential(
               credential,
               descriptor_with_fields([
                 %{"path" => ["$.vc.test"], "filter" => nil}
               ]),
               "jwt_vc"
             ) == :ok
    end

    test "rejects an unknown constraint filter", %{signer: signer} do
      credential =
        sign_credential(signer, %{
          "exp" => :os.system_time(:second) + 10,
          "vc" => %{
            "validFrom" => DateTime.utc_now() |> DateTime.add(-10) |> DateTime.to_iso8601(),
            "test" => "value"
          }
        })

      assert VerifiablePresentations.validate_credential(
               credential,
               descriptor_with_fields([
                 %{"path" => ["$.vc.test"], "filter" => %{"type" => "number"}}
               ]),
               "jwt_vc"
             ) == {:error, "descriptor test has an invalid or unknown filter."}
    end

    test "is valid", %{signer: signer} do
      {:ok, credential, _claims} =
        VerifiablePresentations.Token.generate_and_sign(
          %{
            "exp" => :os.system_time(:second) + 10,
            "vc" => %{
              "validFrom" => DateTime.utc_now() |> DateTime.add(-10) |> DateTime.to_iso8601(),
              "type" => ["VerifiableAttestation"],
              "test" => "pattern"
            }
          },
          signer
        )

      descriptor = %{
        "id" => "test",
        "format" => %{"jwt_vc" => %{"alg" => ["ES256"]}},
        "constraints" => %{
          "fields" => [
            %{
              "path" => ["$.vc.type"],
              "filter" => %{
                "type" => "array",
                "contains" => %{"const" => "VerifiableAttestation"}
              }
            },
            %{
              "path" => ["$.vc.test"],
              "filter" => %{
                "type" => "string",
                "pattern" => "ttern"
              }
            }
          ]
        }
      }

      assert VerifiablePresentations.validate_credential(credential, descriptor, "jwt_vc") ==
               :ok
    end

    test "validates vc+sd-jwt credential", %{signer: signer} do
      disclosure = sd_jwt_disclosure(["salt", "firstname", "firstname"])
      withheld = sd_jwt_disclosure(["other salt", "lastname", "withheld"])

      {:ok, credential_jwt, _claims} =
        VerifiablePresentations.Token.generate_and_sign(
          %{
            "iss" => "issuer",
            "exp" => :os.system_time(:second) + 10,
            "_sd" => [sd_jwt_disclosure_hash(disclosure), sd_jwt_disclosure_hash(withheld)]
          },
          signer
        )

      descriptor = %{
        "id" => "test",
        "format" => %{"vc+sd-jwt" => %{"alg" => ["RS256"]}},
        "constraints" => %{
          "fields" => [
            %{
              "path" => ["$.firstname"],
              "filter" => %{
                "type" => "string",
                "pattern" => "first"
              }
            }
          ]
        }
      }

      credential = credential_jwt <> "~" <> disclosure <> "~"

      assert VerifiablePresentations.validate_credential(credential, descriptor, "vc+sd-jwt") ==
               :ok

      {:ok, vp_token, _claims} =
        VerifiablePresentations.Token.generate_and_sign(
          %{"vp" => %{"verifiableCredential" => [credential]}},
          signer
        )

      submission = %{
        "id" => "test",
        "descriptor_map" => [
          %{
            "id" => "test",
            "format" => "jwt_vp",
            "path" => "$",
            "path_nested" => %{
              "id" => "test",
              "format" => "vc+sd-jwt",
              "path" => "$.vp.verifiableCredential[0]"
            }
          }
        ]
      }

      assert {:ok, [%{"firstname" => "firstname"} = claims]} =
               VerifiablePresentations.presentation_claims(
                 vp_token,
                 submission,
                 %{"input_descriptors" => [descriptor]},
                 nil,
                 nil
               )

      refute Map.has_key?(claims, "lastname")
      refute Map.has_key?(claims, "_sd")
    end

    test "returns an error with invalid vc+sd-jwt disclosure", %{signer: signer} do
      disclosure = sd_jwt_disclosure(["salt", "firstname", "firstname"])
      tampered_disclosure = sd_jwt_disclosure(["salt", "firstname", "tampered"])

      {:ok, credential_jwt, _claims} =
        VerifiablePresentations.Token.generate_and_sign(
          %{
            "iss" => "issuer",
            "exp" => :os.system_time(:second) + 10,
            "_sd" => [sd_jwt_disclosure_hash(disclosure)]
          },
          signer
        )

      descriptor = %{
        "id" => "test",
        "format" => %{"vc+sd-jwt" => %{"alg" => ["RS256"]}},
        "constraints" => %{"fields" => []}
      }

      assert VerifiablePresentations.validate_credential(
               credential_jwt <> "~" <> tampered_disclosure <> "~",
               descriptor,
               "vc+sd-jwt"
             ) == {:error, "contains an invalid disclosure."}
    end
  end

  defp sd_jwt_disclosure(disclosure) do
    disclosure
    |> Jason.encode!()
    |> Base.url_encode64(padding: false)
  end

  defp sd_jwt_disclosure_hash(disclosure) do
    :crypto.hash(:sha256, disclosure) |> Base.url_encode64(padding: false)
  end

  describe "validate_signature/1" do
    test "rejects malformed and non-string tokens" do
      assert {:error, _reason} = VerifiablePresentations.validate_signature("not-a-jwt")

      assert VerifiablePresentations.validate_signature(nil) ==
               {:error, "Proof does not contain a valid JWT."}
    end

    test "trusts the registered signing key instead of the embedded key", %{client: client} do
      payload = %{"exp" => 1}

      credential =
        Client.signatures_adapter(client).verifiable_credential_sign(payload, client, "jwt_vc")

      assert {:ok, jwk, %{"exp" => 1}} =
               VerifiablePresentations.validate_trusted_signature(credential)

      assert Map.take(jwk, ["kty", "n", "e"]) == public_jwk_fixture()
    end

    test "rejects an unregistered signing key even with its public key embedded" do
      key = JOSE.JWK.generate_key({:rsa, 2048})
      public_key = key |> JOSE.JWK.to_public() |> JOSE.JWK.to_map() |> elem(1)

      for headers <- [%{"jwk" => public_key}, %{"kid" => "did:example:untrusted"}] do
        signer = Joken.Signer.create("RS256", %{"pem" => JOSE.JWK.to_pem(key)}, headers)
        jwt = sign_credential(signer, %{})
        assert {:error, reason} = VerifiablePresentations.validate_trusted_signature(jwt)
        assert reason =~ "signature not trusted."
      end
    end

    test "validates a token with a did:key header" do
      {:ok, did, _public_jwk} = Boruta.Did.Crypto.did_key(public_jwk_fixture())

      signer =
        Joken.Signer.create("RS256", %{"pem" => private_key_fixture()}, %{
          "kid" => did <> "#key"
        })

      {:ok, jwt, _claims} =
        VerifiablePresentations.Token.generate_and_sign(%{"exp" => 1}, signer)

      assert {:ok, jwk, %{"exp" => 1}} =
               VerifiablePresentations.validate_signature(jwt)

      assert Map.take(jwk, ["kty", "n", "e"]) == public_jwk_fixture()
    end
  end

  defp sign_credential(signer, claims) do
    {:ok, credential, _claims} =
      VerifiablePresentations.Token.generate_and_sign(claims, signer)

    credential
  end

  defp descriptor_with_fields(fields) do
    %{
      "id" => "test",
      "constraints" => %{"fields" => fields}
    }
  end

  defp credential_with_status(signer, status_url, status_index) do
    sign_credential(signer, %{
      "exp" => :os.system_time(:second) + 10,
      "vc" => %{
        "validFrom" => DateTime.utc_now() |> DateTime.add(-10) |> DateTime.to_iso8601(),
        "credentialStatus" => %{
          "statusListCredential" => status_url,
          "statusListIndex" => status_index
        }
      }
    })
  end

  defp status_list_credential(signer) do
    sign_credential(signer, %{
      "vc" => %{
        "credentialSubject" => %{
          "encodedList" => "2",
          "statusPurpose" => "revocation"
        }
      }
    })
  end

  defp start_tls_server(body, opts \\ []) do
    {:ok, server} = TLSServer.start(body, opts)
    on_exit(fn -> TLSServer.stop(server) end)
    server
  end

  def public_key_fixture do
    "-----BEGIN RSA PUBLIC KEY-----\nMIIBCgKCAQEA1PaP/gbXix5itjRCaegvI/B3aFOeoxlwPPLvfLHGA4QfDmVOf8cU\n8OuZFAYzLArW3PnnwWWy39nVJOx42QRVGCGdUCmV7shDHRsr86+2DlL7pwUa9QyH\nsTj84fAJn2Fv9h9mqrIvUzAtEYRlGFvjVTGCwzEullpsB0GJafopUTFby8WdSq3d\nGLJBB1r+Q8QtZnAxxvolhwOmYkBkkidefmm48X7hFXL2cSJm2G7wQyinOey/U8xD\nZ68mgTakiqS2RtjnFD0dnpBl5CYTe4s6oZKEyFiFNiW4KkR1GVjsKwY9oC2tpyQ0\nAEUMvk9T9VdIltSIiAvOKlwFzL49cgwZDwIDAQAB\n-----END RSA PUBLIC KEY-----\n\n"
  end

  def public_jwk_fixture do
    public_key_fixture()
    |> JOSE.JWK.from_pem()
    |> JOSE.JWK.to_map()
    |> elem(1)
  end

  def jwk_fixture do
    private_key_fixture()
    |> JOSE.JWK.from_pem()
    |> JOSE.JWK.to_public()
    |> JOSE.JWK.to_map()
    |> elem(1)
  end

  def did_jwk_fixture do
    "did:jwk:" <> (Jason.encode!(public_jwk_fixture()) |> Base.url_encode64(padding: false))
  end

  def private_key_fixture do
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1PaP/gbXix5itjRCaegvI/B3aFOeoxlwPPLvfLHGA4QfDmVO\nf8cU8OuZFAYzLArW3PnnwWWy39nVJOx42QRVGCGdUCmV7shDHRsr86+2DlL7pwUa\n9QyHsTj84fAJn2Fv9h9mqrIvUzAtEYRlGFvjVTGCwzEullpsB0GJafopUTFby8Wd\nSq3dGLJBB1r+Q8QtZnAxxvolhwOmYkBkkidefmm48X7hFXL2cSJm2G7wQyinOey/\nU8xDZ68mgTakiqS2RtjnFD0dnpBl5CYTe4s6oZKEyFiFNiW4KkR1GVjsKwY9oC2t\npyQ0AEUMvk9T9VdIltSIiAvOKlwFzL49cgwZDwIDAQABAoIBAG0dg/upL8k1IWiv\n8BNphrXIYLYQmiiBQTPJWZGvWIC2sl7i40yvCXjDjiRnZNK9HwgL94XtALCXYRFR\nJD41bRA3MO5A0HSPIWwJXwS10/cU56HVCNHjwKa6Rz/QiG2kNASMZEMzlvHtrjna\ndx36/sjI3HH8gh1BaTZyiuDE72SMkPbL838jfL1YY9uJ0u6hWFDbdn3sqPfJ6Cnz\n1cu0piT35nkilnIGCNYA0i3lyMeo4XrdXaAJdN9nnqbCi5ewQWqaHbrIIY5LTgzJ\nYlOr3IiecyokFxHCbULXle60u0KqXYgBHmlQJJr1Dj4c9AkQmefjC2jRMlhOrIzo\nIkIUeMECgYEA+MNLB+w6vv1ogqzM3M1OLt6bziWJCn+XkziuMrCiY9KeDD+S70+E\nhfbhM5RjCE3wxC/k59039laT973BmdMHxrDd2zSjOFmCIORv5yrD5oBHMaMZcwuQ\n45Xisi4aoQoOhyznSnjo/RjeQB7qEDzXFznLLNT79HzqyAtCWD3UIu8CgYEA2yik\n9FKl7HJEY94D2K6vNh1AHGnkwIQC72pXzlUrVuwQYngj6/Gkhw8ayFBApHfwVCXj\no9rDYPdNrrAs0Zz0JsiJp6bOCEKCrMYE16UiejUUAg/OZ5eg6+3m3/iWatkzLUuK\n1LIkVBJlEyY0uPuAaBF0V0VleNvfCGhVYOn46+ECgYAUD4OsduNh5YOZDiBTKgdF\nBlSgMiyz+QgbKjX6Bn6B+EkgibvqqonwV7FffHbkA40H9SjLfe52YhL6poXHRtpY\nroillcAX2jgBOQrBJJS5sNyM5y81NNiRUdP/NHKXS/1R71ATlF6NkoTRvOx5NL7P\ns6xryB0tYSl5ylamUQ4bZwKBgHF6FB9mA//wErVbKcayfIqajq2nrwh30kVBXQG7\nW9uAE+PIrWDoF/bOvWFnHHGMoOYRUFNxXKUCqDiBhFNs34aNY6lpV1kzhxIK3ksC\neF2qyhdfM9Kz0mEXJ+pkfw4INNWJPfNv4hueArPtnnMB1rUMBJ+DkU0JG+zwiPTL\ncVZBAoGBAM6kOsh5KGn3aI83g9ZO0TrKLXXFotxJt31Wu11ydj9K33/Qj3UXcxd4\nJPXr600F0DkLeUKBob6BALeHFWcrSz5FGLGRqdRxdv+L6g18WH5m2xEs7o6M6e5I\nIhyUC60ZewJ2M8rV4KgCJJdZE2kENlSgjU92IDVPT9Oetrc7hQJd\n-----END RSA PRIVATE KEY-----\n\n"
  end
end
