# -*- coding: utf-8 -*-
"""自动生成：python tools\\static_sdk.py

引擎版本: ++UE4+Release-4.18
候选偏移均为「候选」，必须经 tools\\discover.py 的运行时校验后才可信。
"""

CANDIDATES = {
    ('UObject', 'vptr'): {
        'offsets': [0],
        'why': 'UE4.18 UObjectBase',
        'verify': 'vtable 落在映像 .rdata',
    },
    ('UObject', 'ClassPrivate'): {
        'offsets': [16],
        'why': 'UE4.18 UObjectBase',
        'verify': '指向对象自身 Class，且 Class->Name 可解',
    },
    ('UObject', 'NamePrivate'): {
        'offsets': [24],
        'why': 'UE4.18 UObjectBase',
        'verify': 'FName 解码出可打印字符串',
    },
    ('UObject', 'OuterPrivate'): {
        'offsets': [32],
        'why': 'UE4.18 UObjectBase',
        'verify': 'Outer 链最终到 UPackage',
    },
    ('UWorld', 'PersistentLevel'): {
        'offsets': [48],
        'why': 'UE4.18 UWorld 首成员组',
        'verify': 'Level 的 Actors[].Outer == Level',
    },
    ('UWorld', 'Levels'): {
        'offsets': [336, 344],
        'why': '4.18 版本间有位移',
        'verify': 'TArray[0] == PersistentLevel',
    },
    ('ULevel', 'Actors'): {
        'offsets': [160, 496],
        'why': 'PUBGM 4.18 社区值',
        'verify': 'TArray<AActor*>，元素 vtable 合法且 Outer==Level',
    },
    ('AActor', 'RootComponent'): {
        'offsets': [336, 464],
        'why': 'PUBGM 4.18 社区值',
        'verify': '指向 USceneComponent，其 ComponentToWorld 含合理坐标',
    },
    ('USceneComponent', 'ComponentToWorld'): {
        'offsets': [496, 544],
        'why': 'PUBGM 4.18 社区值',
        'verify': '4x4 矩阵，平移行 ≈ Actor 世界坐标',
    },
    ('APlayerController', 'PlayerCameraManager'): {
        'offsets': [832, 840],
        'why': 'PUBGM 4.18 社区值',
        'verify': '指向对象里有 CameraCache',
    },
    ('APlayerCameraManager', 'CameraCache'): {
        'offsets': [848],
        'why': 'PUBGM 4.18 社区值',
        'verify': 'POV.ProjectionMatrix 能把自身投影到准星',
    },
    ('USkeletalMeshComponent', 'CachedComponentSpaceTransforms'): {
        'offsets': [1860, 2344],
        'why': 'PUBGM 4.18 社区值',
        'verify': 'FTransform 数组，元素四元数模长≈1',
    },
    ('<game>AActor', 'Health'): {
        'offsets': [],
        'why': 'ShadowTrackerExtra 派生',
        'verify': '受击差分：i32 100→87',
    },
    ('<game>AActor', 'TeamID'): {
        'offsets': [],
        'why': 'ShadowTrackerExtra 派生',
        'verify': '组队差分：同队两 Actor 同值',
    },
    ('<game>AActor', 'bIsAI'): {
        'offsets': [],
        'why': 'ShadowTrackerExtra 派生',
        'verify': '训练场假人 vs 真人对比',
    },
}

GAME_CLASSES = ['AFKCheckComponent.cpp', 'AIActionExecuteComponent.cpp', 'AICarryPlayerComp.cpp', 'AIDebugPanelComponent.cpp', 'AIFollowDebugComp.cpp', 'AIMonsterDropWrapperComponent.cpp', 'ActivityBaseActor.cpp', 'ActivityEctypeSystemComponent.cpp', 'ActivityEmoteActor.cpp', 'ActivityEventState_NAD.cpp', 'ActivityFakePossessComponent.cpp', 'ActivityFakePossessMultiplyComponent.cpp', 'ActivityFloatingActorMovement.cpp', 'ActivityLayoutFakePossessMultiplyComponent.cpp', 'ActivitySpringArmComponent.cpp', 'ActivityUIComponent.cpp', 'AdditionalBackpackHandleComponent.cpp', 'AerofoilMovementComponent.cpp', 'AirAttackCS.cpp', 'AirDropBoxActor.cpp', 'AirDropHelicopterPlane.cpp', 'AirDropSCComponent.cpp', 'AirVehicleComponent.cpp', 'AircraftCharacter.cpp', 'AnimSeqRootCurveComponent.cpp', 'AnimalPartnerBase.cpp', 'AntiGravityVehicleMovementComponent.cpp', 'ArcadeVehicleMovement.cpp', 'AreaChartWidget.cpp', 'AsianColorTargetLeaf.cpp', 'AsianGameBaseTarget.cpp', 'AsianGameEasyBaseTarget.cpp', 'AsianGameTargetTeamSpecial.cpp', 'AsianGamesGameMode.cpp', 'AsianGamesGameState.cpp', 'AsianMoveBase.cpp', 'AttachPlayerToComponent.cpp', 'AvatarBehaviorFeature_ExtraPart.cpp', 'AvatarComponent.cpp', 'AvatarMaterialEffectManager.cpp', 'AvatarResAdvanceCheckDownloadComponent.cpp', 'AvatarSubSystem.cpp', 'AvatarSubSystem_PistolEffect.cpp', 'AvatarSubsystem_ModifyEscapeMechaMaterial.cpp', 'AvatarSubsystem_ModifyMaterialParam.cpp', 'BRGameModeTeam_DeathMatch.cpp', 'BRGameStateTeam_DeathMatch.cpp', 'BRPlayerStateTeam_DeathMatch.cpp', 'BWPKControllerComponent.cpp', 'BackpackCharacterAircraftPetAbilityHandle.cpp', 'BackpackCharacterGeneralEffectAbilityHandle.cpp', 'BackpackUtils.cpp', 'BackpackWeaponAttachHandle.cpp', 'BackpackWeaponHandle.cpp', 'BaseCarRevivalComponent.cpp', 'BattleGenderUI.cpp', 'BattleRoyalTrainingGameMode.cpp', 'BattleRoyaleGameModeBase.cpp', 'BattleRoyaleGameModeBorderland.cpp', 'BattleRoyaleGameModeTeam.cpp', 'BeamComponent.cpp', 'BigWorldGameMode.cpp', 'BigWorldGameState.cpp', 'BloodCore.cpp', 'BotPerception.cpp', 'CG36MusicGameMachine.cpp', 'CapybaraStackCheckSkill.cpp', 'CarRacingGameState.cpp', 'CarRacingUserComponent.cpp', 'CharacterAircraftPetManager.cpp', 'CharacterAvatarComponent.cpp', 'CharacterFlyingComponent.cpp', 'CharacterParachuteComponent.cpp', 'CharacterParachuteComponent_NewWorld.cpp', 'CharacterThrowComponent.cpp', 'CharacterWeaponManagerComponent.cpp', 'ChristmasSledGameplayComponent.cpp', 'CircleMgrComponent.cpp', 'CirclePainVolume_BRLike.cpp', 'ClickActorComponentBase.cpp', 'ClientActorManager.cpp', 'CommonBackpackComponent.cpp', 'CommonBtnComponent.cpp', 'CommonEmoteComponent.cpp', 'CommonRevivalCardHandle.cpp', 'CommonRevivalChipHandle.cpp', 'CommonRevivalComponent.cpp', 'ConvertLandscapeCollisionVerticesToRenderVertices.cpp', 'ConvertibleComponent.cpp', 'CustomActorMoveComponent.cpp', 'CustomMovemeneDolphinMove.cpp', 'CustomMovementBase.cpp', 'CustomMovementCurveBase.cpp', 'CustomMovementFlyBoard.cpp', 'CustomMovementRocketBoy.cpp', 'CustomMovementWriter.h', 'CustomRepaintWidget.cpp', 'CustomScrollBox.cpp', 'DSCommandManager.cpp', 'DayToNightActor.cpp', 'DayToNightActorPVE.cpp', 'DecorateKite.cpp', 'DetectorActor.cpp', 'DolphinDancerComponent.cpp', 'DuoActionPerformance.cpp', 'DuoActionPerformanceAvatarSubSystem.cpp', 'EMPZoneActor.cpp', 'EMPZoneControlComponent.cpp', 'EliteProjectile_Smoke.cpp', 'EmergencyCallActor.cpp', 'EmoteComponent.cpp', 'EntranceManagerComponent.cpp', 'EscalatorBase.cpp', 'EscapeBlackHawkComponent.cpp', 'EscapeInstanceActor.cpp', 'EscapeParamoLavaDamageApplier.cpp', 'ExcavatorComponent.cpp', 'FakePlayerAIController.cpp', 'FeatureCfg.cpp', 'FeatureCfgManager.cpp', 'FeatureCfgUtils.cpp', 'FeatureCfgXmlLoader.cpp', 'FilebasedPlayback.cpp', 'FollowVehicleBaseComponent.cpp', 'ForbitDebuffComponent.cpp', 'Fortress.cpp', 'GMCheatManager.cpp', 'GalaxyFaceUtils.cpp', 'GameModeActorMgrCustomLogin.cpp', 'GameModeMultiActorMgr.cpp', 'GameModeStateBorderland.cpp', 'GameplayTask_PickerPoint.cpp', 'GameplayTask_TeleportCharacter.cpp', 'GenericAvatarDisplayProxyComponent.cpp', 'GenericCharacter.cpp', 'GenericCharacterAvatarDisplayProxyComponent.cpp', 'GlobalRevivalCardHandle.cpp', 'HeroLogicModuleBase.cpp', 'HiderTransComponent.cpp', 'HomelandFakePossessComponent.cpp', 'HoverCraftMovementComponent.cpp', 'HoverVehicleMovementComponent.cpp', 'IDIPSyncComp.cpp', 'IdentityInfoComponent.cpp', 'IngameUIOutliner.cpp', 'InstanceMeshSpawner.cpp', 'InteractiveTreasureBox.cpp', 'LightBeamManagerBaseActor.cpp', 'LostTomb_FolkActor.cpp', 'LostTomb_GameMode.cpp', 'LostTomb_GameState.cpp', 'LostTomb_InstanceActor.cpp', 'LostTomb_PathMove.cpp', 'MagicBattleRoyaleTreasureSubsystem.cpp', 'MapUIFogDisplayComponent.cpp', 'MeleeAttackOwnerInterface.cpp', 'MikuRhythmGameEctypeData.cpp', 'MobaFakeDieComponent.cpp', 'ModularGameplayExampleActorBase.cpp', 'MonsterWeaponManagerComp.cpp', 'MotorgliderFlyComponent.cpp', 'MultiAirlineComponent.cpp', 'MultiMatchTaskComponent.cpp', 'MusicGameComponent.cpp', 'MyriapodEnvReponseComponent.cpp', 'NetAlienationDataModule.cpp', 'NetAlienationPersonalRepComponent.cpp', 'NetTestActor.cpp', 'NewShootTarget.cpp', 'NewYearSculpture.cpp', 'NezhaLotusFloatingActorMovement.cpp', 'NormalProjectileComponent.cpp', 'OBSpectatorDataComponent.cpp', 'OBTransformCharacter.cpp', 'OBTransformCtrlComponent.cpp', 'ObjectPosUIMgr.cpp', 'ObserverHostComponent.cpp', 'ObserverProbeComponent.cpp', 'OnHurtComponent.cpp', 'PESkillTask_ProjectileModifier.cpp', 'PKActivateActor.cpp', 'PKRoomNetAlienationData.cpp', 'PVECommonGameModeActor.cpp', 'PVECommonPlayerState.cpp', 'PVEGameMode.cpp', 'PVEMissle.cpp', 'PVENianAutoTargetingComponent.cpp', 'PVENianDartSwordArrayContainer.cpp', 'PVEProjectileBase.cpp', 'ParachuteFollowComponent.cpp', 'PatternActorMovementComponent.cpp', 'PawnStateRelationOverrider.cpp', 'PeaceMemoryGameModeComponent.cpp', 'PersistBaseComponent.cpp', 'PersistClientStateComponent.cpp', 'PersistEffect.cpp', 'PersistEffectBuff.cpp', 'PersistEffectSkill.cpp', 'PersistEffectSkillCustom.cpp', 'PersistEffectWithState.cpp']
