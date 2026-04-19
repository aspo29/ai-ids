# # ─────────────────────────────────────────────
# # test_behavior.py
# # Step 7: Test BehaviorAgent in isolation
# # Run: python test_behavior.py
# # ─────────────────────────────────────────────

# from agents.behavior_agent import BehaviorAgent

# def main():
#     print("=" * 55)
#     print("  TESTING BEHAVIOR AGENT")
#     print("=" * 55)

#     agent = (
#         BehaviorAgent(filepath='data/sample_behavior.csv')
#         .load()
#         .clean()
#         .engineer_features()
#         .score()
#         .tag_behavior()
#     )

#     flagged = agent.get_flagged()

#     print("\n── FLAGGED USERS ─────────────────────────")
#     if flagged.empty:
#         print("[!] No anomalies detected — try lowering contamination in settings.py")
#     else:
#         # Print key columns only for readability
#         display_cols = [
#             c for c in [
#                 'user_id', 'logon_hour', 'failed_logins',
#                 'db_queries', 'privileged_actions',
#                 'behavior_type', 'source', 'anomaly_score'
#             ] if c in flagged.columns
#         ]
#         print(flagged[display_cols].to_string(index=False))

#     print(f"\n[Test] Total flagged: {len(flagged)}")
#     print("=" * 55)


# if __name__ == '__main__':
#     main()